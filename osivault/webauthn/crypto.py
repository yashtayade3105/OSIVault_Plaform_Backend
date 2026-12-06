import base64
from typing import List, Tuple
from urllib.parse import urlparse

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.options_to_json import options_to_json
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)


def extract_rp_id_and_origin(request, default_origin: str = "http://localhost:5173") -> Tuple[str, str]:
    """
    Extracts the origin and RP ID dynamically from the HTTP request headers.
    """
    origin = request.headers.get("Origin", default_origin) if hasattr(request, "headers") else default_origin
    parsed = urlparse(origin)
    rp_id = parsed.hostname or "localhost"
    return origin, rp_id


def build_registration_options(
    user_id_str: str,
    user_name: str,
    user_display_name: str,
    rp_id: str,
    rp_name: str = "OSIVault Protected System",
    exclude_credential_hex_ids: List[str] = None,
):
    """
    Generates WebAuthn registration options for a hardware key (e.g. YubiKey).
    """
    exclude_credentials = []
    if exclude_credential_hex_ids:
        for cred_hex in exclude_credential_hex_ids:
            try:
                cred_bytes = bytes.fromhex(cred_hex)
                exclude_credentials.append(PublicKeyCredentialDescriptor(id=cred_bytes))
            except (ValueError, TypeError):
                pass

    options = generate_registration_options(
        rp_id=rp_id,
        rp_name=rp_name,
        user_id=user_id_str.encode("utf-8"),
        user_name=user_name,
        user_display_name=user_display_name or user_name,
        exclude_credentials=exclude_credentials if exclude_credentials else None,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    return options, options_to_json(options)


def parse_and_verify_registration(
    credential_data: dict,
    expected_challenge_bytes: bytes,
    expected_origin: str,
    expected_rp_id: str,
):
    """
    Verifies a WebAuthn registration attestation response returned from browser/key.
    """
    verification = verify_registration_response(
        credential=credential_data,
        expected_challenge=expected_challenge_bytes,
        expected_origin=expected_origin,
        expected_rp_id=expected_rp_id,
        require_user_verification=False,
    )
    return verification


def build_authentication_options(
    rp_id: str,
    allow_credential_hex_ids: List[str],
):
    """
    Generates WebAuthn authentication challenge options for YubiKey assertion.
    """
    allow_credentials = []
    for cred_hex in allow_credential_hex_ids:
        try:
            cred_bytes = bytes.fromhex(cred_hex)
            allow_credentials.append(PublicKeyCredentialDescriptor(id=cred_bytes))
        except (ValueError, TypeError):
            pass

    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=allow_credentials if allow_credentials else None,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return options, options_to_json(options)


def parse_and_verify_authentication(
    credential_data: dict,
    expected_challenge_bytes: bytes,
    expected_origin: str,
    expected_rp_id: str,
    public_key_hex: str,
    sign_counter: int,
):
    """
    Verifies a WebAuthn authentication assertion response from YubiKey touch.
    Enforces sign counter tracking to defend against hardware key cloning.
    """
    public_key_bytes = bytes.fromhex(public_key_hex)
    verification = verify_authentication_response(
        credential=credential_data,
        expected_challenge=expected_challenge_bytes,
        expected_origin=expected_origin,
        expected_rp_id=expected_rp_id,
        credential_public_key=public_key_bytes,
        credential_current_sign_count=sign_counter,
        require_user_verification=False,
    )
    return verification


def decode_credential_id_from_base64_or_hex(cred_id_input: str) -> str:
    """
    Safely converts base64url or hex credential ID inputs to clean hex string.
    """
    if not cred_id_input:
        raise ValueError("Credential ID cannot be empty.")
    
    # Check if already hex
    try:
        bytes.fromhex(cred_id_input)
        return cred_id_input.lower()
    except ValueError:
        pass

    # Decode base64 / base64url
    padding = "=" * ((4 - len(cred_id_input) % 4) % 4)
    raw_bytes = base64.urlsafe_b64decode(cred_id_input + padding)
    return raw_bytes.hex().lower()
