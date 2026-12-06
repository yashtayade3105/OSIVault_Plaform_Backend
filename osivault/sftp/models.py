from django.db import models
from django.utils import timezone


class SFTPSuperUser(models.Model):
    username = models.CharField(max_length=150, unique=True)
    email = models.EmailField(unique=True)
    mobile_number = models.CharField(max_length=20, blank=True, null=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "osivault_sftp_superuser"

    def __str__(self):
        return self.username


class SFTPSuperUserYubiKey(models.Model):
    SLOT_CHOICES = [
        ("PRIMARY", "Primary YubiKey Slot"),
        ("BACKUP", "Secondary / Backup YubiKey Slot"),
    ]
    superuser = models.ForeignKey(SFTPSuperUser, on_delete=models.CASCADE, related_name="yubikeys")
    slot_type = models.CharField(max_length=20, choices=SLOT_CHOICES, default="PRIMARY")
    key_label = models.CharField(max_length=255, default="Hardware Security Key")
    credential_id = models.CharField(max_length=512)
    sign_count = models.BigIntegerField(default=0)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "osivault_sftp_superuser_yubikey"

    def __str__(self):
        return f"{self.key_label} ({self.superuser.username})"


class SFTPFileAccessLog(models.Model):
    superuser = models.ForeignKey(SFTPSuperUser, on_delete=models.SET_NULL, null=True, blank=True)
    filename = models.CharField(max_length=512)
    file_path = models.CharField(max_length=1024)
    action = models.CharField(max_length=64, default="ACCESS")
    sha256_hash = models.CharField(max_length=64, blank=True, null=True)
    is_success = models.BooleanField(default=True)
    timestamp = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "osivault_sftp_file_access_log"
        ordering = ["-timestamp"]

    def __str__(self):
        return f"{self.action} on {self.filename}"
