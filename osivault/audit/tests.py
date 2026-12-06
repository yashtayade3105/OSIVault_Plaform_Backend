import os
from unittest.mock import MagicMock, patch

from django.db import connection
from django.http import HttpResponse
from django.test import RequestFactory, TestCase

from edi_vault.models import EDIDocument, EDIDocumentAuditLog
from osivault.audit import (
    AllowlistError,
    ConfigurationError,
    ImmutabilityError,
    OSIVaultAuditMiddleware,
    append,
    checkpoint,
    get_current_actor,
    get_current_tenant,
    verify_chain,
    verify_checkpoint,
    verify_entry,
)
from osivault.audit.crypto import build_checksum_payload, canonical_json, validate_envelope
from osivault.audit.keys import EnvVarKeyProvider, InMemoryKeyProvider
from osivault.audit.models import OSIVaultAuditCheckpoint
from osivault.audit.operations import rotate_key
from osivault.audit.postgres import install_all_audit_triggers, install_postgres_immutability_trigger


class AuditCryptoAndImmutabilityTestCase(TestCase):
    def setUp(self):
        self.kp = InMemoryKeyProvider(current_key=b"test-audit-key-32-bytes-minimum!!", current_key_id="k1")

    def test_validate_envelope_allowlist_and_version(self):
        validate_envelope({"fmt_ver": 1, "mac_alg": "HMAC-SHA-256"})
        with self.assertRaises(AllowlistError):
            validate_envelope({"fmt_ver": 1, "mac_alg": "MD5"})
        with self.assertRaises(AllowlistError):
            validate_envelope({"fmt_ver": 99, "mac_alg": "HMAC-SHA-256"})
        with self.assertRaises(AllowlistError):
            validate_envelope("not-a-dict")

    def test_canonical_json_deterministic_sorting(self):
        a = canonical_json({"b": 2, "a": 1})
        b = canonical_json({"a": 1, "b": 2})
        self.assertEqual(a, b)

    def test_append_verify_chain_and_entry(self):
        e1 = append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", new_values={"x": 1}, key_provider=self.kp)
        e2 = append(EDIDocumentAuditLog, "bob", "t1", "Doc", "2", "UPDATE", old_values={"x": 1}, new_values={"x": 2}, key_provider=self.kp)
        self.assertEqual(e1.previous_hash, "")
        self.assertEqual(e2.previous_hash, e1.entry_hash)

        ok, used, _ = verify_entry(e2, key_provider=self.kp)
        self.assertTrue(ok)
        self.assertEqual(used, "current")

        report = verify_chain(EDIDocumentAuditLog, key_provider=self.kp)
        self.assertTrue(report.is_intact)
        self.assertEqual(report.total_count, 2)
        self.assertEqual(report.current_key_count, 2)

    def test_tamper_detection_breaks_chain(self):
        e1 = append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", key_provider=self.kp)
        append(EDIDocumentAuditLog, "bob", "t1", "Doc", "2", "UPDATE", key_provider=self.kp)

        with connection.cursor() as cursor:
            cursor.execute("UPDATE edi_document_audit_log SET actor = %s WHERE id = %s", ["mallory", e1.pk])

        report = verify_chain(EDIDocumentAuditLog, key_provider=self.kp)
        self.assertFalse(report.is_intact)
        self.assertEqual(report.failed_pk, e1.pk)

    def test_orm_immutability_guards_prohibit_mutation(self):
        entry = append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", key_provider=self.kp)

        entry.actor = "attacker"
        with self.assertRaises(ImmutabilityError):
            entry.save()

        with self.assertRaises(ImmutabilityError):
            entry.delete()

        with self.assertRaises(ImmutabilityError):
            EDIDocumentAuditLog.objects.update(actor="attacker")

        with self.assertRaises(ImmutabilityError):
            EDIDocumentAuditLog.objects.all().delete()

    def test_key_rotation_verifies_old_and_new_entries(self):
        append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", key_provider=self.kp)
        rotate_key(b"rotated-second-key-32bytes-strong!", new_key_id="k2", key_provider=self.kp)
        append(EDIDocumentAuditLog, "alice", "t1", "Doc", "2", "UPDATE", key_provider=self.kp)

        report = verify_chain(EDIDocumentAuditLog, key_provider=self.kp)
        self.assertTrue(report.is_intact)
        self.assertEqual(report.previous_key_count, 1)
        self.assertEqual(report.current_key_count, 1)

    def test_env_key_provider_fail_closed_in_strict_mode(self):
        provider = EnvVarKeyProvider()
        with patch.dict(os.environ, {"OSIVAULT_FORCE_STRICT_AUDIT_KEY": "1"}, clear=False):
            os.environ.pop("OSIVAULT_AUDIT_CURRENT_KEY", None)
            with self.assertRaises(ConfigurationError):
                provider.get_current_key()

        with patch.dict(os.environ, {"OSIVAULT_AUDIT_CURRENT_KEY": "prod-key-xyz", "OSIVAULT_AUDIT_CURRENT_KEY_ID": "kid-9"}):
            key_bytes, key_id = provider.get_current_key()
            self.assertEqual(key_bytes, b"prod-key-xyz")
            self.assertEqual(key_id, "kid-9")

    def test_checkpoint_chains_and_detects_live_tamper(self):
        append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", key_provider=self.kp)
        cp1 = checkpoint(EDIDocumentAuditLog, key_provider=self.kp)
        self.assertEqual(cp1.previous_checkpoint_hash, "")
        rep1 = verify_checkpoint(cp1, EDIDocumentAuditLog, key_provider=self.kp)
        self.assertTrue(rep1.is_valid)

        append(EDIDocumentAuditLog, "alice", "t1", "Doc", "2", "UPDATE", key_provider=self.kp)
        cp2 = checkpoint(EDIDocumentAuditLog, key_provider=self.kp)
        self.assertEqual(cp2.previous_checkpoint_hash, cp1.checkpoint_hash)
        self.assertTrue(verify_checkpoint(cp2, EDIDocumentAuditLog, key_provider=self.kp).is_valid)

        # Older cp1 should flag live table advancement
        self.assertFalse(verify_checkpoint(cp1, EDIDocumentAuditLog, key_provider=self.kp).live_ok)

    def test_postgres_trigger_identifier_validation_and_mock_execution(self):
        with self.assertRaises(ValueError):
            install_postgres_immutability_trigger("bad_table; DROP TABLE users;--")

        # On sqlite vendor, install_all_audit_triggers cleanly no-ops returning 0
        self.assertEqual(install_all_audit_triggers(), 0)

        mock_conn = MagicMock()
        mock_conn.vendor = "postgresql"
        mock_conn.introspection.table_names.return_value = ["edi_document_audit_log", "osivault_webauthn_auditlog"]
        with patch("osivault.audit.postgres.connection", mock_conn):
            count = install_all_audit_triggers(using_connection=mock_conn)
        self.assertEqual(count, 2)
        self.assertGreaterEqual(mock_conn.cursor.return_value.__enter__.return_value.execute.call_count, 6)

    def test_audit_middleware_sets_and_resets_thread_locals(self):
        rf = RequestFactory()
        req = rf.get("/api/documents/", HTTP_X_TENANT_ID="acme-corp")
        req.user = MagicMock(is_authenticated=True, username="sec_ops")

        captured = {}

        def _view(_req):
            captured["actor"] = get_current_actor()
            captured["tenant"] = get_current_tenant()
            return HttpResponse("ok")

        mw = OSIVaultAuditMiddleware(_view)
        mw(req)
        self.assertEqual(captured["actor"], "sec_ops")
        self.assertEqual(captured["tenant"], "acme-corp")
        self.assertEqual(get_current_actor(), "system")
        self.assertEqual(get_current_tenant(), "default")

    def test_format_iso_timestamp_normalizes_utc(self):
        from datetime import datetime, timedelta, timezone as py_tz
        from osivault.audit.crypto import format_iso_timestamp

        ist = py_tz(timedelta(hours=5, minutes=30))
        dt_ist = datetime(2026, 12, 6, 17, 30, 0, tzinfo=ist)
        self.assertEqual(format_iso_timestamp(dt_ist), "2026-12-06T12:00:00.000000Z")

        dt_naive = datetime(2026, 12, 6, 12, 0, 0)
        self.assertEqual(format_iso_timestamp(dt_naive), "2026-12-06T12:00:00.000000Z")

    def test_build_checksum_payload_handles_none_values(self):
        payload = build_checksum_payload(
            envelope={"fmt_ver": 1, "mac_alg": "HMAC-SHA-256"},
            previous_hash="",
            timestamp_str="2026-12-06T00:00:00.000000Z",
            actor="sys",
            tenant="t1",
            resource_type="Doc",
            resource_id="1",
            action="CREATE",
            old_values=None,
            new_values=None,
        )
        self.assertEqual(payload["old_values"], {})
        self.assertEqual(payload["new_values"], {})

    def test_env_provider_previous_key_lookup(self):
        provider = EnvVarKeyProvider()
        with patch.dict(os.environ, {"OSIVAULT_AUDIT_PREVIOUS_KEY": "old-hmac-secret", "OSIVAULT_AUDIT_PREVIOUS_KEY_ID": "k0"}):
            k_bytes, k_id = provider.get_previous_key()
            self.assertEqual(k_bytes, b"old-hmac-secret")
            self.assertEqual(k_id, "k0")

    def test_verify_entry_rejects_corrupt_json_envelope(self):
        entry = append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", key_provider=self.kp)
        entry.envelope = "{broken-json"
        ok, _, _ = verify_entry(entry, key_provider=self.kp)
        self.assertFalse(ok)

    def test_verify_chain_early_exit_when_full_report_false(self):
        e1 = append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", key_provider=self.kp)
        append(EDIDocumentAuditLog, "bob", "t1", "Doc", "2", "UPDATE", key_provider=self.kp)
        with connection.cursor() as cursor:
            cursor.execute("UPDATE edi_document_audit_log SET actor = %s WHERE id = %s", ["tampered", e1.pk])
        rep = verify_chain(EDIDocumentAuditLog, key_provider=self.kp, full_report=False)
        self.assertFalse(rep.is_intact)
        self.assertEqual(rep.total_count, 1)

    def test_verify_checkpoint_detects_tampered_mac_in_db(self):
        append(EDIDocumentAuditLog, "alice", "t1", "Doc", "1", "CREATE", key_provider=self.kp)
        cp = checkpoint(EDIDocumentAuditLog, key_provider=self.kp)
        with connection.cursor() as cursor:
            cursor.execute("UPDATE osivault_audit_checkpoint SET checkpoint_hash = %s WHERE id = %s", ["00" * 32, cp.pk])
        cp.refresh_from_db()
        rep = verify_checkpoint(cp, EDIDocumentAuditLog, key_provider=self.kp)
        self.assertFalse(rep.mac_ok)
        self.assertFalse(rep.is_valid)

