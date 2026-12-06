import json
import logging
from typing import Any, Dict, List, Tuple

from osivault.audit import append
from osivault.webauthn.crypto import (
    build_authentication_options,
    build_registration_options,
    decode_credential_id_from_base64_or_hex,
    parse_and_verify_authentication,
    parse_and_verify_registration,
)
from osivault.webauthn.models import (
    OSIVaultWebAuthnAuditLog,
    WebAuthnChallenge,
    WebAuthnCredential,
)

logger = logging.getLogger(__name__)


def _log_webauthn_event(action: str, details: str, user: Any = None, extra_data: dict = None):
    """
    Helper function to append a cryptographic tamper-evident log to OSIVaultWebAuthnAuditLog.
    """
    try:
        performed_by = getattr(user, "email", None) or getattr(user, "username", None) or str(user) if user else "System"
        tenant_name = getattr(user, "tenant", "system") if hasattr(user, "tenant") else "system"
        user_id_str = str(getattr(user, "pk", "0"))

        new_vals = {"details": details}
        if extra_data:
            new_vals.update(extra_data)

        # Append tamper-evident audit log
        append(
            model_class=OSIVaultWebAuthnAuditLog,
            actor=performed_by,
            tenant=tenant_name,
            resource_type="WEBAUTHN",
            resource_id=user_id_str,
            action=action.upper(),
            old_values={},
            new_values=new_vals,
            module="WEBAUTHN",
            details=details,
            performed_by=performed_by,
        )
    except Exception as e:
        logger.error(f"Failed to log WebAuthn audit event: {e}")


def create_registration_options(
    user: Any,
    rp_id: str = "localhost",
    rp_name: str = "OSIVault Protected System",
    max_credentials_per_user: int = 5,
) -> Dict[str, Any]:
    """
    Creates WebAuthn registration challenge options for registering a new YubiKey / Hardware Key.
    """
    if WebAuthnCredential.objects.filter(user=user).count() >= max_credentials_per_user:
        raise ValueError(f"User has reached the maximum limit of {max_credentials_per_user} security keys.")

    # Exclude all existing registered credential IDs across all users to prevent cross-account key reuse
    existing_creds = WebAuthnCredential.objects.all().values_list("credential_id", flat=True)

    options, options_json_str = build_registration_options(
        user_id_str=str(user.pk),
        user_name=getattr(user, "email", None) or getattr(user, "username", str(user.pk)),
        user_display_name=getattr(user, "name", None) or getattr(user, "email", str(user.pk)),
        rp_id=rp_id,
        rp_name=rp_name,
        exclude_credential_hex_ids=list(existing_creds),
    )

    # Save transient challenge
    WebAuthnChallenge.objects.filter(user=user, type="registration").delete()
    WebAuthnChallenge.objects.create(user=user, challenge=options.challenge.hex(), type="registration")

    _log_webauthn_event("KEY_REGISTER_INIT", "Generated YubiKey registration options challenge", user=user)
    return json.loads(options_json_str)


def complete_registration(
    user: Any,
    credential_data: dict,
    origin: str = "http://localhost:5173",
    rp_id: str = "localhost",
    key_name: str = "Security Key",
) -> WebAuthnCredential:
    """
    Verifies and completes registration of a YubiKey hardware credential.
    """
    try:
        challenge_obj = WebAuthnChallenge.objects.get(user=user, type="registration")
        expected_challenge_bytes = bytes.fromhex(challenge_obj.challenge)
    except WebAuthnChallenge.DoesNotExist:
        raise ValueError("WebAuthn registration challenge not found or expired.")

    verification = parse_and_verify_registration(
        credential_data=credential_data,
        expected_challenge_bytes=expected_challenge_bytes,
        expected_origin=origin,
        expected_rp_id=rp_id,
    )

    credential = WebAuthnCredential.objects.create(
        user=user,
        credential_id=verification.credential_id.hex(),
        public_key=verification.credential_public_key.hex(),
        sign_counter=verification.sign_count,
        name=credential_data.get("name", key_name) or key_name,
    )

    challenge_obj.delete()

    _log_webauthn_event(
        "KEY_REGISTER_SUCCESS",
        f"Registered new YubiKey Hardware Security Key '{credential.name}' (ID: {credential.credential_id[:16]}...)",
        user=user,
        extra_data={"credential_id": credential.credential_id},
    )

    return credential


def create_authentication_options(user: Any, rp_id: str = "localhost") -> Dict[str, Any]:
    """
    Generates WebAuthn authentication challenge options for YubiKey login assertion.
    """
    user_credentials = WebAuthnCredential.objects.filter(user=user)
    if not user_credentials.exists():
        raise ValueError("User has no registered WebAuthn Security Keys.")

    cred_ids = list(user_credentials.values_list("credential_id", flat=True))

    options, options_json_str = build_authentication_options(rp_id=rp_id, allow_credential_hex_ids=cred_ids)

    WebAuthnChallenge.objects.filter(user=user, type="authentication").delete()
    WebAuthnChallenge.objects.create(user=user, challenge=options.challenge.hex(), type="authentication")

    _log_webauthn_event("KEY_AUTH_INIT", "Generated YubiKey authentication challenge", user=user)
    return json.loads(options_json_str)


def complete_authentication(
    user: Any,
    credential_data: dict,
    origin: str = "http://localhost:5173",
    rp_id: str = "localhost",
) -> Tuple[bool, WebAuthnCredential]:
    """
    Verifies YubiKey assertion authentication response.
    Enforces hardware key sign_counter validation to defend against cloned key replay attacks!
    """
    try:
        challenge_obj = WebAuthnChallenge.objects.get(user=user, type="authentication")
        expected_challenge_bytes = bytes.fromhex(challenge_obj.challenge)
    except WebAuthnChallenge.DoesNotExist:
        raise ValueError("WebAuthn authentication challenge not found or expired.")

    raw_cred_id = credential_data.get("id")
    if not raw_cred_id:
        raise ValueError("Credential ID is missing from response.")

    cred_id_hex = decode_credential_id_from_base64_or_hex(raw_cred_id)

    try:
        stored_cred = WebAuthnCredential.objects.get(user=user, credential_id=cred_id_hex)
    except WebAuthnCredential.DoesNotExist:
        raise ValueError(f"Hardware Key Credential '{cred_id_hex[:16]}...' is not registered to this account.")

    verification = parse_and_verify_authentication(
        credential_data=credential_data,
        expected_challenge_bytes=expected_challenge_bytes,
        expected_origin=origin,
        expected_rp_id=rp_id,
        public_key_hex=stored_cred.public_key,
        sign_counter=stored_cred.sign_counter,
    )

    # Check for cloning attack (sign_count must increase unless non-zero counter disabled)
    if verification.new_sign_count < stored_cred.sign_counter:
        _log_webauthn_event(
            "KEY_CLONE_ALERT",
            f"SECURITY ALERT: YubiKey hardware clone detected! Sign counter decreased from {stored_cred.sign_counter} to {verification.new_sign_count}",
            user=user,
            extra_data={"credential_id": stored_cred.credential_id},
        )
        raise ValueError("Security Key verification failed: Possible cloned hardware key detected!")

    stored_cred.sign_counter = verification.new_sign_count
    stored_cred.save()

    challenge_obj.delete()

    _log_webauthn_event(
        "KEY_AUTH_SUCCESS",
        f"Successfully authenticated via YubiKey Hardware Security Key '{stored_cred.name}'",
        user=user,
        extra_data={"credential_id": stored_cred.credential_id, "new_sign_count": verification.new_sign_count},
    )

    return True, stored_cred


def delete_user_credential(user: Any, credential_pk: Any) -> bool:
    """
    Deletes a registered WebAuthn credential for a user.
    """
    try:
        cred = WebAuthnCredential.objects.get(user=user, id=credential_pk)
        cred_name = cred.name
        cred_id = cred.credential_id
        cred.delete()

        _log_webauthn_event(
            "KEY_DELETE",
            f"Deleted YubiKey Security Key '{cred_name}' (ID: {cred_id[:16]}...)",
            user=user,
            extra_data={"credential_id": cred_id},
        )
        return True
    except WebAuthnCredential.DoesNotExist:
        raise ValueError("Security key credential not found.")


def list_user_credentials(user: Any) -> List[Dict[str, Any]]:
    """
    Lists all registered security key credentials for a user.
    """
    creds = WebAuthnCredential.objects.filter(user=user)
    return [
        {
            "id": str(c.id),
            "name": c.name,
            "credential_id_preview": f"{c.credential_id[:16]}...",
            "created_at": c.created_at.isoformat(),
            "last_used": c.last_used.isoformat() if c.last_used else c.created_at.isoformat(),
        }
        for c in creds
    ]
