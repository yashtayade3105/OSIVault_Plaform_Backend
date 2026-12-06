from django.apps import AppConfig


class SFTPConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "osivault.sftp"
    label = "osivault_sftp"
    verbose_name = "OSIVault SFTP Module"
