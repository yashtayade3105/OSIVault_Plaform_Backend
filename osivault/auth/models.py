from django.db import models
from django.conf import settings


class UserMFAProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="mfa_profile")
    email_verified = models.BooleanField(default=True)
    mfa_enabled = models.BooleanField(default=True)
    preferred_method = models.CharField(max_length=50, default="WEBAUTHN")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "osivault_user_mfa_profile"

    def __str__(self):
        return f"MFA Profile ({self.user.username})"


class UserWebAuthnKey(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="yubikeys")
    credential_id = models.CharField(max_length=512, unique=True)
    public_key = models.TextField(blank=True, default="")
    sign_count = models.BigIntegerField(default=0)
    device_name = models.CharField(max_length=255, default="YubiKey 5C NFC")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "osivault_user_webauthn_key"

    def __str__(self):
        return f"{self.device_name} ({self.user.username})"


class UserTOTPDevice(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="totp_device")
    secret_key = models.CharField(max_length=128)
    is_verified = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "osivault_user_totp_device"

    def __str__(self):
        return f"TOTP ({self.user.username})"


class EmailOTPVerification(models.Model):
    email = models.EmailField()
    otp_code = models.CharField(max_length=12)
    purpose = models.CharField(max_length=50, default="LOGIN_MFA")
    is_verified = models.BooleanField(default=False)
    attempts = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "osivault_email_otp_verification"

    def __str__(self):
        return f"OTP for {self.email} ({self.purpose})"
