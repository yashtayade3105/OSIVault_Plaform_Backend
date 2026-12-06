from django.apps import AppConfig


class OSIVaultWebAuthnConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "osivault.webauthn"
    label = "osivault_webauthn"
    verbose_name = "OSIVault WebAuthn / YubiKey Hardware Authentication"
