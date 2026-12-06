from django.apps import AppConfig
from django.db.models.signals import post_migrate


def _install_pg_triggers_post_migrate(sender, **kwargs):
    try:
        from django.db import connections
        from osivault.audit.postgres import install_all_audit_triggers

        using = kwargs.get("using") or "default"
        conn = connections[using]
        if conn.vendor == "postgresql":
            install_all_audit_triggers(using_connection=conn)
    except Exception:
        pass


class AuditConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "osivault.audit"
    verbose_name = "OSIVault Audit Module"

    def ready(self):
        post_migrate.connect(
            _install_pg_triggers_post_migrate,
            dispatch_uid="osivault_install_pg_audit_triggers",
        )
