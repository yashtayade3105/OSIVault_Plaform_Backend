import time
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from django.test import TestCase

from osivault.auth.asserter import WebAuthnAsserter, WebAuthnRegistrar
from osivault.auth.recovery import RecoveryCodes
from osivault.auth.totp import TOTPVerifier
from osivault.sign import SignatureVerificationError, sign, verify
from osivault.tokens.jwt import TokenError, issue, jwks_document, rotate, verify as verify_jwt
from osivault.watch import baseline, inventory, report


class AuthSignTokensWatchTestCase(TestCase):
    def test_totp_rfc6238_and_replay_protection(self):
        verifier = TOTPVerifier("JBSWY3DPEHPK3PXP")
        step = int(time.time()) // verifier.interval
        code = verifier._generate_code(step)
        self.assertTrue(verifier.verify(code, user_id="user_totp_1"))
        # Replay of exact same code in same window is rejected
        self.assertFalse(verifier.verify(code, user_id="user_totp_1"))
        self.assertFalse(verifier.verify("000000", user_id="user_totp_2"))

    def test_recovery_codes_generate_and_verify(self):
        res = RecoveryCodes.generate(count=8)
        self.assertEqual(len(res.plaintext_codes), 8)
        self.assertEqual(len(res.hashed_codes), 8)
        self.assertTrue(RecoveryCodes.verify(res.plaintext_codes[0].lower(), res.hashed_codes))
        self.assertFalse(RecoveryCodes.verify("ZZZZ-9999", res.hashed_codes))

    def test_webauthn_asserter_and_registrar_helpers(self):
        asserter = WebAuthnAsserter(rp_id="osivault.io")
        res = asserter.verify("cred-1")
        self.assertTrue(res.is_valid)
        self.assertEqual(res.rp_id, "osivault.io")

        registrar = WebAuthnRegistrar(rp_id="osivault.io")
        opts = registrar.generate_registration_options("1", "alice")
        self.assertIn("challenge", opts)

    def test_sign_and_verify_rs256_ed25519_and_allowlist(self):
        priv_ed = ed25519.Ed25519PrivateKey.generate()
        pub_ed = priv_ed.public_key()
        env = sign(b'{"amount":500}', key=priv_ed, key_id="ed-k1")
        self.assertTrue(env.startswith("OSV1-SIG$Ed25519$ed-k1$"))
        verified = verify(env, public_key=pub_ed)
        self.assertEqual(verified.payload, b'{"amount":500}')

        with self.assertRaises(SignatureVerificationError):
            verify("OSV1-SIG$HS256$k1$SHA256$ab$cd", public_key=pub_ed)

        tampered = env[:-2] + ("AA" if not env.endswith("AA") else "BB")
        with self.assertRaises(SignatureVerificationError):
            verify(tampered, public_key=pub_ed)

    def test_jwt_issue_verify_jwks_and_expiration(self):
        priv, pub, kid = rotate()
        jwks = jwks_document([(pub, kid, "RS256")])
        self.assertEqual(jwks["keys"][0]["kid"], kid)

        tok = issue({"sub": "user-42", "iss": "osivault"}, private_key=priv, key_id=kid, ttl_seconds=600)
        claims = verify_jwt(tok, public_key_or_jwks=jwks, expected_issuer="osivault")
        self.assertEqual(claims["sub"], "user-42")

        with self.assertRaises(TokenError):
            verify_jwt(tok, public_key_or_jwks=jwks, expected_issuer="wrong-issuer")

        expired_tok = issue({"sub": "user-42"}, private_key=priv, key_id=kid, ttl_seconds=-10)
        with self.assertRaises(TokenError):
            verify_jwt(expired_tok, public_key_or_jwks=pub)

    def test_watch_inventory_baseline_and_report(self):
        inv = inventory()
        self.assertIn("AES-256-GCM", inv["ciphers"])
        base = baseline()
        self.assertEqual(base["status"], "SECURE")
        rep = report()
        self.assertTrue(rep["is_compliant"])
        self.assertEqual(rep["overall_score"], 100)

    def test_jwt_rejects_malformed_and_nbf_and_alg_none(self):
        priv, pub, kid = rotate()
        with self.assertRaises(TokenError):
            verify_jwt("not-three-parts", public_key_or_jwks=pub)

        import base64, json
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        pay = base64.urlsafe_b64encode(json.dumps({"sub": "admin"}).encode()).decode().rstrip("=")
        with self.assertRaises(TokenError):
            verify_jwt(f"{hdr}.{pay}.sig", public_key_or_jwks=pub)

        future_nbf = issue({"sub": "u1", "nbf": int(time.time()) + 3600}, private_key=priv, key_id=kid)
        with self.assertRaises(TokenError):
            verify_jwt(future_nbf, public_key_or_jwks=pub)

    def test_sign_rs256_roundtrip_and_missing_key_error(self):
        priv_rsa, pub_rsa, kid = rotate()
        env = sign("webhook-body", key=priv_rsa, alg="RS256", key_id=kid)
        parsed = verify(env, public_key=pub_rsa)
        self.assertEqual(parsed.sig_alg, "RS256")
        self.assertEqual(parsed.payload, b"webhook-body")

        with self.assertRaises(SignatureVerificationError):
            verify(env, public_key=None)

    def test_auth_models_crud_and_str_representations(self):
        from django.contrib.auth import get_user_model
        from osivault.auth.models import EmailOTPVerification, UserMFAProfile, UserTOTPDevice, UserWebAuthnKey

        User = get_user_model()
        u = User.objects.create_user(username="mfa_user", email="mfa@onesmarter.com", password="Password123!")
        prof = UserMFAProfile.objects.create(user=u, preferred_method="WEBAUTHN")
        key = UserWebAuthnKey.objects.create(user=u, credential_id="cred-mfa-1", device_name="YubiKey Bio")
        totp = UserTOTPDevice.objects.create(user=u, secret_key="JBSWY3DPEHPK3PXP")
        otp = EmailOTPVerification.objects.create(email="mfa@onesmarter.com", otp_code="654321")

        self.assertIn("mfa_user", str(prof))
        self.assertIn("YubiKey Bio", str(key))
        self.assertIn("mfa_user", str(totp))
        self.assertIn("mfa@onesmarter.com", str(otp))

    def test_watch_report_contains_all_seven_compliant_modules(self):
        rep = report()
        self.assertEqual(rep["total_modules"], 7)
        for mod_key in ["fields", "audit", "auth", "sftp", "tokens", "sign", "watch"]:
            self.assertTrue(rep["modules"][mod_key]["is_compliant"])

    def test_totp_accepts_previous_window_drift_and_recovery_trims_spaces(self):
        verifier = TOTPVerifier("JBSWY3DPEHPK3PXP")
        prev_step = (int(time.time()) // verifier.interval) - 1
        prev_code = verifier._generate_code(prev_step)
        self.assertTrue(verifier.verify(prev_code, user_id="drift_user", window=1))

        res = RecoveryCodes.generate(count=3)
        self.assertTrue(RecoveryCodes.verify(f"  {res.plaintext_codes[1]}  ", res.hashed_codes))

    def test_jwt_mints_unique_jti_per_token_even_for_identical_claims(self):
        priv, pub, kid = rotate()
        t1 = issue({"sub": "same"}, private_key=priv, key_id=kid)
        t2 = issue({"sub": "same"}, private_key=priv, key_id=kid)
        c1 = verify_jwt(t1, public_key_or_jwks=pub)
        c2 = verify_jwt(t2, public_key_or_jwks=pub)
        self.assertNotEqual(c1["jti"], c2["jti"])


