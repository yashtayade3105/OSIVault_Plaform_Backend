import base64
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, RequestFactory, TestCase

from osivault.audit import verify_chain
from osivault.webauthn.crypto import (
    decode_credential_id_from_base64_or_hex,
    extract_rp_id_and_origin,
)
from osivault.webauthn.models import OSIVaultWebAuthnAuditLog, WebAuthnChallenge, WebAuthnCredential
from osivault.webauthn.operations import (
    complete_authentication,
    complete_registration,
    create_authentication_options,
    create_registration_options,
    delete_user_credential,
    list_user_credentials,
)

User = get_user_model()


class WebAuthnUnitAndViewsTestCase(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="yash_sec", email="yash@onesmarter.com", password="StrongPass2026!")
        self.staff_user = User.objects.create_user(
            username="admin_sec", email="admin@onesmarter.com", password="StrongPass2026!", is_staff=True
        )
        self.client = Client()

    def test_decode_credential_id_hex_and_base64url(self):
        raw = b"\x01\x02\xab\xcd\xef"
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        self.assertEqual(decode_credential_id_from_base64_or_hex(raw.hex()), raw.hex())
        self.assertEqual(decode_credential_id_from_base64_or_hex(b64), raw.hex())
        with self.assertRaises(ValueError):
            decode_credential_id_from_base64_or_hex("")

    def test_extract_rp_id_and_origin(self):
        rf = RequestFactory()
        req = rf.get("/", HTTP_ORIGIN="https://app.osivault.io")
        origin, rp_id = extract_rp_id_and_origin(req)
        self.assertEqual(origin, "https://app.osivault.io")
        self.assertEqual(rp_id, "app.osivault.io")

    def test_registration_and_max_limit_and_audit_chain(self):
        opts = create_registration_options(self.user, rp_id="osivault.io")
        self.assertIn("challenge", opts)
        self.assertEqual(WebAuthnChallenge.objects.filter(user=self.user, type="registration").count(), 1)

        fake_verif = SimpleNamespace(
            credential_id=b"hardware-key-1",
            credential_public_key=b"public-cose-key-1",
            sign_count=1,
        )
        with patch("osivault.webauthn.operations.parse_and_verify_registration", return_value=fake_verif):
            cred = complete_registration(
                user=self.user,
                credential_data={"name": "YubiKey 5C NFC"},
                origin="https://osivault.io",
                rp_id="osivault.io",
            )
        self.assertEqual(cred.name, "YubiKey 5C NFC")
        self.assertEqual(len(list_user_credentials(self.user)), 1)
        self.assertTrue(verify_chain(OSIVaultWebAuthnAuditLog).is_intact)

        for i in range(4):
            WebAuthnCredential.objects.create(
                user=self.user,
                credential_id=f"extra-cred-{i}",
                public_key="aabb",
                sign_counter=0,
            )
        with self.assertRaises(ValueError):
            create_registration_options(self.user, rp_id="osivault.io")

    def test_authentication_success_and_clone_detection_and_delete(self):
        cred = WebAuthnCredential.objects.create(
            user=self.user,
            credential_id=b"key-clone-test".hex(),
            public_key=b"pubkey".hex(),
            sign_counter=10,
            name="Primary Token",
        )
        auth_opts = create_authentication_options(self.user, rp_id="osivault.io")
        self.assertIn("challenge", auth_opts)

        # Clone attack: new_sign_count < stored sign_counter (10)
        clone_verif = SimpleNamespace(new_sign_count=3)
        with patch("osivault.webauthn.operations.parse_and_verify_authentication", return_value=clone_verif):
            with self.assertRaises(ValueError):
                complete_authentication(
                    user=self.user,
                    credential_data={"id": cred.credential_id},
                    origin="https://osivault.io",
                    rp_id="osivault.io",
                )
        self.assertTrue(OSIVaultWebAuthnAuditLog.objects.filter(action="KEY_CLONE_ALERT").exists())

        # Valid monotonic counter increment
        valid_verif = SimpleNamespace(new_sign_count=12)
        with patch("osivault.webauthn.operations.parse_and_verify_authentication", return_value=valid_verif):
            ok, updated_cred = complete_authentication(
                user=self.user,
                credential_data={"id": cred.credential_id},
                origin="https://osivault.io",
                rp_id="osivault.io",
            )
        self.assertTrue(ok)
        self.assertEqual(updated_cred.sign_counter, 12)

        self.assertTrue(delete_user_credential(self.user, cred.id))
        self.assertEqual(WebAuthnCredential.objects.filter(user=self.user).count(), 0)
        self.assertTrue(verify_chain(OSIVaultWebAuthnAuditLog).is_intact)

    def test_webauthn_views_with_session_and_auth_middleware(self):
        # Unauthenticated hits fail closed cleanly with 401/403 (NO AttributeError on request.user!)
        self.assertEqual(self.client.get("/osivault/webauthn/register/options/").status_code, 401)
        self.assertEqual(self.client.get("/osivault/webauthn/credentials/").status_code, 401)
        self.assertEqual(self.client.get("/osivault/webauthn/audit/verify/").status_code, 403)

        # Unknown user / missing identifier on login options
        self.assertEqual(
            self.client.post("/osivault/webauthn/login/options/", data="{}", content_type="application/json").status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/osivault/webauthn/login/options/",
                data=json.dumps({"email": "missing@corp.com"}),
                content_type="application/json",
            ).status_code,
            404,
        )

        # Authenticated session works cleanly with SessionMiddleware + AuthenticationMiddleware
        self.client.force_login(self.user)
        reg_res = self.client.get("/osivault/webauthn/register/options/")
        self.assertEqual(reg_res.status_code, 200)
        self.assertIn("challenge", reg_res.json())

        list_res = self.client.get("/osivault/webauthn/credentials/")
        self.assertEqual(list_res.status_code, 200)
        self.assertTrue(list_res.json()["success"])

        # Non-staff user gets 403 on audit verify; staff gets 200
        self.assertEqual(self.client.get("/osivault/webauthn/audit/verify/").status_code, 403)
        self.client.force_login(self.staff_user)
        ver_res = self.client.get("/osivault/webauthn/audit/verify/")
        self.assertEqual(ver_res.status_code, 200)
        self.assertTrue(ver_res.json()["is_intact"])

    def test_auth_portal_and_mfa_routes(self):
        portal_res = self.client.get("/osivault/auth/portal/")
        self.assertEqual(portal_res.status_code, 200)
        self.assertIn("OSIVault", portal_res.content.decode("utf-8"))

        mfa_res = self.client.get("/osivault/auth/api/user/mfa-status/?email=sec@onesmarter.com")
        self.assertEqual(mfa_res.status_code, 200)
        self.assertTrue(mfa_res.json()["mfa_required"])

        opt_res = self.client.get("/osivault/auth/api/webauthn/assertion/options/")
        self.assertEqual(opt_res.status_code, 200)
        self.assertIn("challenge", opt_res.json()["options"])

        ver_res = self.client.get("/osivault/auth/api/webauthn/assertion/verify/")
        self.assertEqual(ver_res.status_code, 200)
        self.assertTrue(ver_res.json()["verified"])

    def test_registration_and_auth_error_edge_cases(self):
        # Complete registration without prior challenge raises ValueError
        with self.assertRaises(ValueError):
            complete_registration(user=self.user, credential_data={}, origin="https://osivault.io", rp_id="osivault.io")

        # Authentication options fails when no keys registered
        with self.assertRaises(ValueError):
            create_authentication_options(self.user, rp_id="osivault.io")

        # Register key for user, verify another user cannot delete or authenticate with it
        other = User.objects.create_user(username="other_u", email="other@onesmarter.com", password="Password123!")
        cred = WebAuthnCredential.objects.create(
            user=self.user, credential_id="aa11bb22", public_key="cc33dd44", sign_counter=1, name="Key"
        )
        with self.assertRaises(ValueError):
            delete_user_credential(other, cred.id)

        # Auth verify missing id raises ValueError
        create_authentication_options(self.user, rp_id="osivault.io")
        with self.assertRaises(ValueError):
            complete_authentication(self.user, credential_data={}, origin="https://osivault.io", rp_id="osivault.io")

    def test_webauthn_login_verify_creates_session(self):
        cred = WebAuthnCredential.objects.create(
            user=self.user, credential_id="deadbeef01", public_key="cafe", sign_counter=1, name="YubiKey"
        )
        create_authentication_options(self.user, rp_id="localhost")
        with patch("osivault.webauthn.operations.parse_and_verify_authentication", return_value=SimpleNamespace(new_sign_count=2)):
            res = self.client.post(
                "/osivault/webauthn/login/verify/",
                data=json.dumps({"email": self.user.email, "id": cred.credential_id}),
                content_type="application/json",
            )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["success"])
        # Session middleware persisted authenticated user
        self.assertEqual(self.client.get("/osivault/webauthn/credentials/").status_code, 200)

