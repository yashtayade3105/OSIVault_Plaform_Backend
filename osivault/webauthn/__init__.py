"""
osivault.webauthn: Hardware key (WebAuthn / YubiKey) authentication module.
"""

def __getattr__(name):
    if name in {
        "complete_authentication",
        "complete_registration",
        "create_authentication_options",
        "create_registration_options",
        "delete_user_credential",
        "list_user_credentials",
    }:
        from osivault.webauthn import operations
        return getattr(operations, name)
    if name in {
        "OSIVaultWebAuthnCredential",
        "OSIVaultWebAuthnChallenge",
        "OSIVaultWebAuthnAuditLog",
        "WebAuthnCredential",
        "WebAuthnChallenge",
    }:
        from osivault.webauthn import models
        return getattr(models, name)
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")


__all__ = [
    "create_registration_options",
    "complete_registration",
    "create_authentication_options",
    "complete_authentication",
    "delete_user_credential",
    "list_user_credentials",
    "OSIVaultWebAuthnCredential",
    "OSIVaultWebAuthnChallenge",
    "OSIVaultWebAuthnAuditLog",
    "WebAuthnCredential",
    "WebAuthnChallenge",
]
