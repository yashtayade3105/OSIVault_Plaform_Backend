import uuid
from django.conf import settings
from django.db import models
from django.utils import timezone
from osivault.audit.models import OSIVaultAuditLog


class OSIVaultWebAuthnCredential(models.Model):
    """
    Abstract Base Model for WebAuthn / YubiKey Hardware Security Credentials.
    Consuming projects can subclass this to add tenant foreign keys or custom metadata.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webauthn_credentials",
    )
    credential_id = models.CharField(max_length=1024, unique=True, db_index=True)
    public_key = models.TextField()  # Hex-encoded COSE public key bytes
    sign_counter = models.BigIntegerField(default=0)  # Hardware key cloning defense
    name = models.CharField(max_length=255, default="Security Key")
    created_at = models.DateTimeField(auto_now_add=True)
    last_used = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.name} ({self.credential_id[:16]}...)"


class WebAuthnCredential(OSIVaultWebAuthnCredential):
    """
    Concrete default model for storing WebAuthn hardware credentials.
    """

    class Meta:
        app_label = "osivault_webauthn"
        db_table = "osivault_webauthn_credential"
        verbose_name = "WebAuthn Security Key Credential"
        verbose_name_plural = "WebAuthn Security Key Credentials"


class OSIVaultWebAuthnChallenge(models.Model):
    """
    Abstract Base Model for transient WebAuthn registration/authentication challenges.
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webauthn_challenges",
    )
    challenge = models.CharField(max_length=255)
    type = models.CharField(max_length=50)  # 'registration' or 'authentication'
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        abstract = True
        ordering = ["-created_at"]

    def __str__(self):
        return f"Challenge [{self.type}] for {self.user}"


class WebAuthnChallenge(OSIVaultWebAuthnChallenge):
    """
    Concrete default model for transient WebAuthn challenges.
    """

    class Meta:
        app_label = "osivault_webauthn"
        db_table = "osivault_webauthn_challenge"
        verbose_name = "WebAuthn Challenge"
        verbose_name_plural = "WebAuthn Challenges"


class OSIVaultWebAuthnAuditLog(OSIVaultAuditLog):
    """
    Dedicated separate tamper-evident audit log table specifically for WebAuthn / YubiKey hardware actions.
    Inherits HMAC-SHA-256 checksum hashing, previous_hash chain linkage, and PostgreSQL immutability triggers.
    """

    timestamp = models.DateTimeField(db_index=True, default=timezone.now)
    module = models.CharField(max_length=100, default="WEBAUTHN")
    details = models.TextField(default="")
    performed_by = models.CharField(max_length=255, default="System")

    class Meta:
        app_label = "osivault_webauthn"
        db_table = "osivault_webauthn_auditlog"
        ordering = ["-timestamp"]
        verbose_name = "WebAuthn Cryptographic Audit Log"
        verbose_name_plural = "WebAuthn Cryptographic Audit Logs"
