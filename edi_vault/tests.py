import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import TestCase, override_settings
from rest_framework import status
from rest_framework.test import APIClient

from edi_vault.models import (
    EDIAuditEvent,
    EDIDocument,
    EDIDocumentAuditLog,
    EDIMemberAuditLog,
    EDIMemberRecord,
    SaaSCompanyCentralAuditLog,
)
from edi_vault.parser import EDIParser
from osivault.audit import verify_chain
from osivault.fields import SearchHash
from osivault.sftp.models import SFTPFileAccessLog, SFTPSuperUser, SFTPSuperUserYubiKey

SAMPLE_834_EDI = (
    "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*RECEIVER456    *261206*1200*^*00501*000000001*0*P*:~"
    "GS*BE*SENDER123*RECEIVER456*20261206*1200*1*X*005010X220A1~"
    "ST*834*0001*005010X220A1~"
    "N1*P5*OneSmarter Benefits*FI*123456789~"
    "N1*IN*Apex Health Plan*FI*987654321~"
    "INS*Y*18*021*28*A*E**FT~"
    "REF*0F*MEM1001~"
    "REF*1L*POL88990011~"
    "NM1*IL*1*TAYADE*YASH*A***34*MEM1001~"
    "N3*100 Sovereign Blvd~"
    "N4*Austin*TX*78701~"
    "DMG*D8*19980515*M~"
    "HD*030**HLT*FAM~"
    "INS*Y*01*021*28*A*E**FT~"
    "REF*0F*MEM1002~"
    "REF*1L*POL88990022~"
    "NM1*IL*1*DOE*JANE****34*MEM1002~"
    "N3*200 Cypress Ave~"
    "N4*Tampa*FL*33602~"
    "DMG*D8*19940220*F~"
    "HD*030**DEN*IND~"
    "SE*20*0001~GE*1*1~IEA*1*000000001~"
)


class EDIParserUnitTestCase(TestCase):
    def test_parse_834_multi_member(self):
        parsed = EDIParser.parse_content(SAMPLE_834_EDI)
        self.assertEqual(parsed["headers"]["file_type"], "834_BENEFIT_ENROLLMENT")
        self.assertEqual(parsed["headers"]["interchange_control_number"], "000000001")
        self.assertEqual(parsed["headers"]["sponsor_name"], "OneSmarter Benefits")
        self.assertEqual(parsed["headers"]["insurer_name"], "Apex Health Plan")
        self.assertEqual(parsed["total_members"], 2)
        self.assertEqual(parsed["members"][0]["first_name"], "YASH")
        self.assertEqual(parsed["members"][0]["policy_number"], "POL88990011")

    def test_parse_835_and_270_and_837_headers(self):
        for st_code, expected_type in [
            ("835", "835_PAYMENT_REMITTANCE"),
            ("270", "270_ELIGIBILITY_REQ"),
            ("837", "837_HEALTH_CLAIM"),
        ]:
            parsed = EDIParser.parse_content(f"ST*{st_code}*0001~SE*2*0001~")
            self.assertEqual(parsed["headers"]["file_type"], expected_type)
            self.assertEqual(parsed["total_members"], 1)  # default fallback member

    def test_parse_empty_text_returns_unknown(self):
        parsed = EDIParser.parse_content("")
        self.assertEqual(parsed["headers"]["file_type"], "UNKNOWN_EDI")
        self.assertEqual(parsed["total_members"], 0)


class EDIVaultEndToEndAPITestCase(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

    def _upload_sample(self, filename="benefit_834.edi"):
        uploaded = SimpleUploadedFile(filename, SAMPLE_834_EDI.encode("utf-8"), content_type="text/plain")
        with override_settings(SERVER_VAULT_DIRECTORY=self.tmpdir.name):
            return self.client.post("/api/documents/upload/", {"file": uploaded}, format="multipart")

    def test_upload_missing_file_returns_400(self):
        res = self.client.post("/api/documents/upload/", {}, format="multipart")
        self.assertEqual(res.status_code, status.HTTP_400_BAD_REQUEST)

    def test_upload_encrypts_disk_and_pii_and_fires_audit_signals(self):
        res = self._upload_sample("sample_upload.edi")
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        doc_id = res.data["document"]["id"]
        doc = EDIDocument.objects.get(pk=doc_id)
        self.assertTrue(doc.is_encrypted_on_disk)
        self.assertEqual(doc.status, "STORED_ENCRYPTED")
        self.assertEqual(doc.total_records_parsed, 2)

        disk_path = Path(self.tmpdir.name) / "sample_upload.edi"
        self.assertTrue(disk_path.is_file())
        raw_disk = disk_path.read_bytes()
        self.assertTrue(raw_disk.startswith(b"OSIV1$"))
        self.assertNotIn(b"TAYADE", raw_disk)

        # Raw SQL check: zero plaintext PII stored on disk DB columns
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT policy_number, dob, address, city, metadata_json, policy_number_bhash "
                "FROM edi_vault_edimemberrecord WHERE document_id = %s ORDER BY id ASC",
                [doc.id],
            )
            row = cursor.fetchone()
        self.assertTrue(str(row[0]).startswith("OSV1$AES-256-GCM$"))
        self.assertTrue(str(row[1]).startswith("OSV1$AES-256-GCM$"))
        self.assertTrue(str(row[2]).startswith("OSV1$AES-256-GCM$"))
        self.assertTrue(str(row[3]).startswith("OSV1$AES-256-GCM$"))
        self.assertTrue(str(row[4]).startswith("OSV1$AES-256-GCM$"))
        self.assertEqual(row[5], SearchHash("POL88990011"))

        # ORM transparently decrypts PII
        member = EDIMemberRecord.objects.filter(document=doc).order_by("id").first()
        self.assertEqual(member.policy_number, "POL88990011")
        self.assertEqual(member.city, "Austin")
        self.assertEqual(member.metadata_json["coverage_plan"], "HLT - FAM")

        # Audit signals registered properly for EDIDocument & SaaSCompanyCentralAuditLog
        self.assertGreaterEqual(EDIDocumentAuditLog.objects.count(), 1)
        self.assertGreaterEqual(SaaSCompanyCentralAuditLog.objects.count(), 1)
        self.assertTrue(verify_chain(EDIDocumentAuditLog).is_intact)
        self.assertTrue(verify_chain(SaaSCompanyCentralAuditLog).is_intact)

    def test_document_update_and_delete_preserves_audit_chain(self):
        res = self._upload_sample("chain_test.edi")
        doc = EDIDocument.objects.get(pk=res.data["document"]["id"])
        doc.sponsor_name = "Updated Sponsor Corp"
        doc.save()

        upd_log = EDIDocumentAuditLog.objects.filter(action="UPDATE").order_by("-pk").first()
        self.assertIsNotNone(upd_log)
        self.assertEqual(upd_log.old_values.get("sponsor_name"), "OneSmarter Benefits")
        self.assertEqual(upd_log.new_values.get("sponsor_name"), "Updated Sponsor Corp")

        doc.delete()
        del_log = EDIDocumentAuditLog.objects.filter(action="DELETE").order_by("-pk").first()
        self.assertIsNotNone(del_log)
        self.assertTrue(verify_chain(EDIDocumentAuditLog).is_intact)
        self.assertTrue(verify_chain(SaaSCompanyCentralAuditLog).is_intact)

    def test_documents_list_detail_audit_dashboard_and_vault_list(self):
        res = self._upload_sample("detail_test.edi")
        doc_id = res.data["document"]["id"]

        list_res = self.client.get("/api/documents/")
        self.assertEqual(list_res.status_code, status.HTTP_200_OK)
        self.assertEqual(list_res.data["count"], 1)

        detail_res = self.client.get(f"/api/documents/{doc_id}/")
        self.assertEqual(detail_res.status_code, status.HTTP_200_OK)
        self.assertEqual(len(detail_res.data["data"]["members"]), 2)

        missing_res = self.client.get("/api/documents/99999/")
        self.assertEqual(missing_res.status_code, status.HTTP_404_NOT_FOUND)

        audit_res = self.client.get("/api/audit/")
        self.assertEqual(audit_res.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(len(audit_res.data["results"]), 2)

        with override_settings(SERVER_VAULT_DIRECTORY=self.tmpdir.name):
            stats_res = self.client.get("/api/dashboard/stats/")
            self.assertEqual(stats_res.status_code, status.HTTP_200_OK)
            files_res = self.client.get("/api/server-directory/files/")
            self.assertEqual(files_res.status_code, status.HTTP_200_OK)
            self.assertEqual(files_res.data["total_files"], 1)
            self.assertTrue(files_res.data["results"][0]["is_encrypted"])

    def test_members_search_by_name_id_and_blind_index(self):
        self._upload_sample("members_search.edi")

        res_name = self.client.get("/api/members/?search=YASH")
        self.assertEqual(res_name.status_code, status.HTTP_200_OK)
        self.assertEqual(res_name.data["count"], 1)

        res_policy = self.client.get("/api/members/?search=POL88990022")
        self.assertEqual(res_policy.status_code, status.HTTP_200_OK)
        self.assertEqual(res_policy.data["count"], 1)
        self.assertEqual(res_policy.data["results"][0]["member_id"], "MEM1002")

        res_none = self.client.get("/api/members/?search=DOES_NOT_EXIST")
        self.assertEqual(res_none.status_code, status.HTTP_200_OK)
        self.assertEqual(res_none.data["count"], 0)

    def test_path_traversal_rejected_on_sftp_encrypt_and_decrypt(self):
        with override_settings(SERVER_VAULT_DIRECTORY=self.tmpdir.name):
            for bad_name in ["../settings.py", "..\\..\\db.sqlite3", "/etc/passwd", "sub/file.edi", "."]:
                enc_res = self.client.post("/api/osivault/sftp/encrypt-file/", {"filename": bad_name}, format="json")
                self.assertEqual(enc_res.status_code, status.HTTP_400_BAD_REQUEST)

                dec_res = self.client.post(
                    "/api/osivault/sftp/decrypt-file/",
                    {"filename": bad_name, "username": "sftp_admin"},
                    format="json",
                )
                self.assertEqual(dec_res.status_code, status.HTTP_400_BAD_REQUEST)

    def test_sftp_encrypt_and_decrypt_flow_with_yubikey_and_passphrase(self):
        su = SFTPSuperUser.objects.create(username="sftp_admin", email="admin@onesmarter.com", is_active=True)
        SFTPSuperUserYubiKey.objects.create(
            superuser=su,
            slot_type="PRIMARY",
            key_label="YubiKey 5C",
            credential_id="yk-cred-001",
            sign_count=5,
        )
        plain_path = Path(self.tmpdir.name) / "plain.edi"
        plain_path.write_text(SAMPLE_834_EDI, encoding="utf-8")

        with override_settings(SERVER_VAULT_DIRECTORY=self.tmpdir.name):
            # Superuser & log endpoints
            self.assertEqual(self.client.get("/api/osivault/sftp/superusers/").data["active_superusers"], 1)

            # Encrypt plaintext file
            enc_res = self.client.post("/api/osivault/sftp/encrypt-file/", {"filename": "plain.edi"}, format="json")
            self.assertEqual(enc_res.status_code, status.HTTP_200_OK)
            self.assertEqual(enc_res.data["status"], "success")
            self.assertTrue(plain_path.read_bytes().startswith(b"OSIV1$"))

            # Already encrypted returns info
            re_enc = self.client.post("/api/osivault/sftp/encrypt-file/", {"filename": "plain.edi"}, format="json")
            self.assertEqual(re_enc.data["status"], "info")

            # Wrong passphrase rejected when OSIVAULT_SFTP_PASSPHRASE configured
            with patch.dict(os.environ, {"OSIVAULT_SFTP_PASSPHRASE": "VaultPass2026!"}):
                bad_pass = self.client.post(
                    "/api/osivault/sftp/decrypt-file/",
                    {"filename": "plain.edi", "username": "sftp_admin", "password": "wrong"},
                    format="json",
                )
                self.assertEqual(bad_pass.status_code, status.HTTP_401_UNAUTHORIZED)

                ok_dec = self.client.post(
                    "/api/osivault/sftp/decrypt-file/",
                    {"filename": "plain.edi", "username": "sftp_admin", "password": "VaultPass2026!"},
                    format="json",
                )
                self.assertEqual(ok_dec.status_code, status.HTTP_200_OK)
                self.assertIn("ISA*00*", ok_dec.data["preview"])

            # Unknown superuser returns 401
            no_user = self.client.post(
                "/api/osivault/sftp/decrypt-file/",
                {"filename": "plain.edi", "username": "ghost"},
                format="json",
            )
            self.assertEqual(no_user.status_code, status.HTTP_401_UNAUTHORIZED)
            self.assertGreaterEqual(SFTPFileAccessLog.objects.count(), 2)
            self.assertEqual(self.client.get("/api/osivault/sftp/logs/").status_code, status.HTTP_200_OK)

    def test_fields_inspect_search_and_rotate_keys_api(self):
        self._upload_sample("rotate_test.edi")

        inspect_res = self.client.get("/api/osivault/fields/inspect/")
        self.assertEqual(inspect_res.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(inspect_res.data["count"], 2)
        first = inspect_res.data["results"][0]
        self.assertTrue(str(first["raw_db_encrypted"]["dob"]).startswith("OSV1$"))

        search_res = self.client.get("/api/osivault/fields/search/?query=POL88990011")
        self.assertEqual(search_res.status_code, status.HTTP_200_OK)
        self.assertEqual(search_res.data["records_found"], 1)

        rot_res = self.client.post("/api/osivault/fields/rotate-keys/", {}, format="json")
        self.assertEqual(rot_res.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(rot_res.data["rotated_records"], 2)

        # ORM still cleanly decrypts rotated values
        rec = EDIMemberRecord.objects.filter(policy_number_bhash=SearchHash("POL88990011")).first()
        self.assertEqual(rec.policy_number, "POL88990011")

    def test_audit_verify_chain_and_checkpoint_api(self):
        self._upload_sample("audit_api.edi")
        logs_res = self.client.get("/api/osivault/audit/logs/?table=central")
        self.assertEqual(logs_res.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(logs_res.data["count"], 1)

        ver_res = self.client.post("/api/osivault/audit/verify-chain/", {"table": "document"}, format="json")
        self.assertEqual(ver_res.status_code, status.HTTP_200_OK)
        self.assertTrue(ver_res.data["is_intact"])

        cp_res = self.client.post("/api/osivault/audit/checkpoint/", {"table": "central"}, format="json")
        self.assertEqual(cp_res.status_code, status.HTTP_200_OK)
        self.assertTrue(cp_res.data["is_valid"])

    def test_admin_token_protection_across_edi_sensitive_routes(self):
        with patch.dict(os.environ, {"OSIVAULT_ADMIN_TOKEN": "top-secret-ops"}):
            for method, path_url in [
                ("get", "/api/osivault/fields/inspect/"),
                ("get", "/api/osivault/auth/inspect/"),
                ("post", "/api/osivault/fields/rotate-keys/"),
                ("post", "/api/osivault/audit/checkpoint/"),
                ("post", "/api/osivault/sftp/encrypt-file/"),
                ("post", "/api/osivault/sftp/decrypt-file/"),
            ]:
                res = getattr(self.client, method)(path_url, {}, format="json")
                self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

            auth_ok = self.client.get("/api/osivault/auth/inspect/", HTTP_X_OSIVAULT_ADMIN_TOKEN="top-secret-ops")
            self.assertEqual(auth_ok.status_code, status.HTTP_200_OK)

    def test_upload_sanitizes_directory_prefix_on_filename(self):
        res = self._upload_sample("../../nested/safe_benefit.edi")
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        doc = EDIDocument.objects.get(pk=res.data["document"]["id"])
        self.assertEqual(doc.file_name, "safe_benefit.edi")
        self.assertTrue((Path(self.tmpdir.name) / "safe_benefit.edi").is_file())

    def test_list_server_directory_distinguishes_plaintext_and_encrypted(self):
        (Path(self.tmpdir.name) / "clear.txt").write_text("PLAINTEXT", encoding="utf-8")
        self._upload_sample("locked.edi")
        with override_settings(SERVER_VAULT_DIRECTORY=self.tmpdir.name):
            res = self.client.get("/api/server-directory/files/")
            self.assertEqual(res.status_code, status.HTTP_200_OK)
            by_name = {f["filename"]: f for f in res.data["results"]}
            self.assertFalse(by_name["clear.txt"]["is_encrypted"])
            self.assertEqual(by_name["clear.txt"]["header_magic"], "PLAINTEXT")
            self.assertTrue(by_name["locked.edi"]["is_encrypted"])
            self.assertEqual(by_name["locked.edi"]["header_magic"], "OSIV")

    def test_documents_ordered_newest_first_and_detail_has_audit(self):
        self._upload_sample("first.edi")
        self._upload_sample("second.edi")
        list_res = self.client.get("/api/documents/")
        self.assertEqual(list_res.data["count"], 2)
        self.assertEqual(list_res.data["results"][0]["file_name"], "second.edi")

        doc_id = list_res.data["results"][0]["id"]
        det = self.client.get(f"/api/documents/{doc_id}/")
        self.assertGreaterEqual(len(det.data["data"]["audit_events"]), 2)

    def test_verify_chain_all_tables_and_missing_file_404(self):
        self._upload_sample("all_tables.edi")
        for tbl in ["central", "document", "member"]:
            res = self.client.post("/api/osivault/audit/verify-chain/", {"table": tbl}, format="json")
            self.assertEqual(res.status_code, status.HTTP_200_OK)
            self.assertTrue(res.data["is_intact"])

        with override_settings(SERVER_VAULT_DIRECTORY=self.tmpdir.name):
            r404 = self.client.post("/api/osivault/sftp/encrypt-file/", {"filename": "nope.edi"}, format="json")
            self.assertEqual(r404.status_code, status.HTTP_404_NOT_FOUND)

    def test_member_full_name_fallback_and_encrypt_wrapper(self):
        from edi_vault.views import encrypt_payload_aes256
        from osivault.sftp.crypto import decrypt_file_payload

        doc = EDIDocument.objects.create(file_name="m.edi", sha256_checksum="0" * 64)
        mem = EDIMemberRecord.objects.create(document=doc, member_id="MEM-ONLY-ID")
        self.assertEqual(mem.full_name, "MEM-ONLY-ID")

        evt = EDIAuditEvent.objects.create(document=doc, action="TEST_EVT", details="Details text")
        self.assertIn("TEST_EVT", str(evt))

        blob = encrypt_payload_aes256(b"WRAPPER_PAYLOAD")
        self.assertEqual(decrypt_file_payload(blob), b"WRAPPER_PAYLOAD")

    def test_dashboard_stats_uses_real_uploaded_counts(self):
        self._upload_sample("stats_real.edi")
        with override_settings(SERVER_VAULT_DIRECTORY=self.tmpdir.name):
            stats = self.client.get("/api/dashboard/stats/").data["data"]
            self.assertEqual(stats["total_documents"], 1)
            self.assertEqual(stats["total_members_parsed"], 2)
            self.assertEqual(stats["encrypted_vault_files"], 1)


