import os
import sys
from django.apps import AppConfig
from django.db.backends.signals import connection_created


def _enable_sqlite_wal_mode(sender, connection, **kwargs):
    """
    Configures SQLite in Write-Ahead Logging (WAL) mode for high-concurrency
    production reads and writes without file lock contention.
    """
    if connection.vendor == "sqlite":
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA busy_timeout=30000;")
            cursor.execute("PRAGMA foreign_keys=ON;")


class NewsConfig(AppConfig):
    name = "news"

    def ready(self):
        # Always configure SQLite WAL mode on database connection creation
        connection_created.connect(_enable_sqlite_wal_mode, dispatch_uid="osivault_sqlite_wal")

        # Avoid running daemon thread during migrations, fixtures, tests, Celery processes, or one-off scripts
        cmd_whitelist_block = [
            "makemigrations",
            "migrate",
            "collectstatic",
            "dumpdata",
            "loaddata",
            "flush",
            "showmigrations",
            "createsuperuser",
            "dbshell",
            "test",
            "shell",
            "check",
            "celery",
            "-c",
        ]
        if any(cmd in sys.argv for cmd in cmd_whitelist_block):
            return
        if "celery" in os.path.basename(sys.argv[0]).lower():
            return
        if os.environ.get("OSIVAULT_USE_CELERY_ONLY", "False").lower() in ("true", "1", "yes"):
            return

        # In runserver mode, only launch in the main worker process
        is_runserver = "runserver" in sys.argv
        if is_runserver and os.environ.get("RUN_MAIN") != "true":
            return

        try:
            from .scheduler import start_hourly_threat_intelligence_daemon
            start_hourly_threat_intelligence_daemon()
        except Exception:
            pass
