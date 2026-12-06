"""
OSIVault SFTP Module Utilities
"""
import os
from django.conf import settings


def get_sftp_vault_directory() -> str:
    """Returns local vault directory path, creating it if it doesn't exist."""
    directory = getattr(settings, "SERVER_VAULT_DIRECTORY", None)
    if not directory:
        directory = os.environ.get("OSIVAULT_SFTP_DIRECTORY", str(settings.BASE_DIR / "media" / "Server_Directory"))
    os.makedirs(directory, exist_ok=True)
    return str(directory)
