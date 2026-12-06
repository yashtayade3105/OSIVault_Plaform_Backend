import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase

from osivault.fields import EncryptedJSONField, EncryptedTextField, SearchHash, decrypt, encrypt, rotate_dek
from osivault.fields.crypto import FieldEncryptionError
from osivault.fields.kms import LocalKeyringProvider
from osivault.sftp.client import SecureSFTPClient, StrictHostKeyPolicy
from osivault.sftp.crypto import decrypt_file_payload, encrypt_file_payload, get_sftp_encryption_key


class SFTPAndFieldCryptoTestCase(TestCase):
    def test_sftp_encrypt_decrypt_roundtrip_and_env_key(self):
        payload = b"ISA*00*SENSITIVE_HIPAA_RECORD~"
        enc, used_key, sha_hash = encrypt_file_payload(payload)
        self.assertTrue(enc.startswith(b"OSIV1$"))
        self.assertEqual(len(sha_hash), 64)
        self.assertEqual(decrypt_file_payload(enc, key=used_key), payload)

        with patch.dict(os.environ, {"OSIVAULT_SFTP_KEY": "custom-production-sftp-secret"}):
            env_key = get_sftp_encryption_key()
            self.assertEqual(len(env_key), 32)
            env_enc = encrypt_file_payload(payload)
            self.assertEqual(decrypt_file_payload(env_enc), payload)

    def test_sftp_client_download_and_host_key_pinning(self):
        policy = StrictHostKeyPolicy("SHA256:abc123")
        self.assertTrue(policy.verify("sha256:abc123"))
        self.assertFalse(policy.verify("SHA256:rogue-server"))

        with tempfile.TemporaryDirectory() as tmpdir:
            src_file = Path(tmpdir) / "remote.edi"
            dst_file = Path(tmpdir) / "local.edi"
            src_file.write_bytes(b"TEST_EDI_CONTENT")

            with SecureSFTPClient("sftp.internal", expected_fingerprint="SHA256:abc123") as cli:
                res = cli.download_file(str(src_file), str(dst_file), decrypt_at_rest=False)
            self.assertEqual(res["status"], "STORED_ENCRYPTED")
            self.assertTrue(dst_file.read_bytes().startswith(b"OSIV1$"))

    def test_field_encrypt_decrypt_context_binding_and_tamper(self):
        ct = encrypt("SSN-123-45-6789", context="patient:1")
        self.assertTrue(ct.startswith("OSV1$AES-256-GCM$"))
        self.assertEqual(decrypt(ct, context="patient:1"), "SSN-123-45-6789")

        with self.assertRaises(FieldEncryptionError):
            decrypt(ct, context="patient:2")

        with self.assertRaises(FieldEncryptionError):
            decrypt("OSV1$RC4$default$invalid", context="patient:1")

    def test_field_rotate_dek_and_blind_index(self):
        ct1 = encrypt("POL998877", context="policy")
        ct2 = rotate_dek(ct1, context="policy", key_id="v2")
        self.assertNotEqual(ct1, ct2)
        self.assertIn("$v2$", ct2)
        self.assertEqual(decrypt(ct2, context="policy"), "POL998877")
        self.assertEqual(SearchHash("POL998877"), SearchHash("POL998877"))
        self.assertNotEqual(SearchHash("POL998877"), SearchHash("OTHER"))

    def test_django_field_subclasses_roundtrip(self):
        tf = EncryptedTextField(context="notes")
        ct = tf.get_prep_value("Confidential Clinical Note")
        self.assertTrue(ct.startswith("OSV1$"))
        self.assertEqual(tf.from_db_value(ct, None, None), "Confidential Clinical Note")
        self.assertEqual(tf.get_prep_value(ct), ct)  # idempotent on already encrypted

        jf = EncryptedJSONField(context="meta")
        jct = jf.get_prep_value({"plan": "Gold", "active": True})
        self.assertTrue(jct.startswith("OSV1$"))
        self.assertEqual(jf.from_db_value(jct, None, None), {"plan": "Gold", "active": True})

    def test_local_keyring_provider_fail_closed_in_strict_prod(self):
        provider = LocalKeyringProvider()
        with patch.dict(os.environ, {"ENVIRONMENT": "production", "OSIVAULT_FORCE_STRICT_FIELD_KEY": "1"}):
            os.environ.pop("OSIVAULT_FIELD_KEY", None)
            with self.assertRaises(ValueError):
                provider.get_master_key()

        with patch.dict(os.environ, {"OSIVAULT_FIELD_KEY": "my-prod-32-byte-secret-key-val!!"}):
            k = provider.get_master_key()
            self.assertEqual(len(k), 32)

    def test_legacy_osiv_four_byte_header_decryption_compatibility(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key = get_sftp_encryption_key()
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, b"LEGACY_EDI_BODY", b"osivault.sftp.v1")
        legacy_blob = b"OSIV" + nonce + ct
        self.assertEqual(decrypt_file_payload(legacy_blob, key=key), b"LEGACY_EDI_BODY")

    def test_tampered_sftp_ciphertext_fails_authentication(self):
        from cryptography.exceptions import InvalidTag

        enc = bytearray(encrypt_file_payload(b"TOP_SECRET_EDI"))
        enc[-1] ^= 0xFF
        with self.assertRaises(InvalidTag):
            decrypt_file_payload(bytes(enc))

    def test_sftp_upload_file_returns_checksum_and_size(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            local_src = Path(tmpdir) / "outbound.edi"
            local_src.write_bytes(b"ISA*OUTBOUND*")
            with SecureSFTPClient("sftp.partner.internal") as cli:
                meta = cli.upload_file(str(local_src), "/remote/stage.edi")
            self.assertEqual(meta["status"], "UPLOADED")
            self.assertEqual(meta["bytes_transferred"], len(b"ISA*OUTBOUND*"))
            self.assertEqual(len(meta["sha256"]), 64)
            with self.assertRaises(FileNotFoundError):
                cli.upload_file(str(Path(tmpdir) / "missing.edi"), "/remote/none.edi")

    def test_encrypted_fields_none_and_base64_keyring(self):
        tf = EncryptedTextField()
        self.assertIsNone(tf.get_prep_value(None))
        self.assertIsNone(tf.from_db_value(None, None, None))
        self.assertIsNone(tf.to_python(None))

        jf = EncryptedJSONField()
        self.assertIsNone(jf.get_prep_value(None))
        self.assertIsNone(jf.from_db_value(None, None, None))
        self.assertEqual(jf.to_python({"a": 1}), {"a": 1})

        import base64
        b64_key = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
        with patch.dict(os.environ, {"OSIVAULT_FIELD_KEY": b64_key}):
            raw_key = LocalKeyringProvider().get_master_key()
            self.assertEqual(raw_key, b"0123456789abcdef0123456789abcdef")

