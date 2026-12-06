"""
OSIVault 1-Line Audit Signal Auto-Registration
"""
from typing import Type, Optional
from django.db.models.signals import post_save, post_delete
from django.forms.models import model_to_dict
from osivault.audit.models import OSIVaultAuditLog
from osivault.audit.operations import append
from osivault.audit.middleware import get_current_actor, get_current_tenant


def register_audit_signal(
    target_model_class,
    audit_model_class: Type[OSIVaultAuditLog] = OSIVaultAuditLog,
    tenant_name: Optional[str] = None,
    actor_field: str = "updated_by",
):
    """
    1-Line Registration: Automatically captures CREATE, UPDATE, and DELETE
    events on target_model_class and writes Merkle-chained audit logs into audit_model_class.
    """
    if getattr(audit_model_class._meta, "abstract", False):
        try:
            from osivault.webauthn.models import OSIVaultWebAuthnAuditLog
            audit_model_class = OSIVaultWebAuthnAuditLog
        except Exception:
            pass

    resource_type = target_model_class.__name__


    def _on_save(sender, instance, created, **kwargs):
        actor = getattr(instance, actor_field, None) or get_current_actor()
        tenant = tenant_name or get_current_tenant()
        resource_id = str(instance.pk)

        # Convert instance fields to dict safely
        try:
            data = model_to_dict(instance)
            # Serialize non-JSON serializable values to string
            clean_data = {k: str(v) if not isinstance(v, (int, float, bool, str, dict, list, type(None))) else v for k, v in data.items()}
        except Exception:
            clean_data = {"pk": str(instance.pk)}

        action = "CREATE" if created else "UPDATE"
        append(
            model_class=audit_model_class,
            actor=str(actor),
            tenant=str(tenant),
            resource_type=resource_type,
            resource_id=resource_id,
            action=action,
            old_values={} if created else None,
            new_values=clean_data,
        )

    def _on_delete(sender, instance, **kwargs):
        actor = getattr(instance, actor_field, None) or get_current_actor()
        tenant = tenant_name or get_current_tenant()
        resource_id = str(instance.pk)

        try:
            data = model_to_dict(instance)
            clean_data = {k: str(v) if not isinstance(v, (int, float, bool, str, dict, list, type(None))) else v for k, v in data.items()}
        except Exception:
            clean_data = {"pk": str(instance.pk)}

        append(
            model_class=audit_model_class,
            actor=str(actor),
            tenant=str(tenant),
            resource_type=resource_type,
            resource_id=resource_id,
            action="DELETE",
            old_values=clean_data,
            new_values={},
        )

    dispatch_uid_save = f"osivault_audit_{target_model_class.__name__}_save"
    dispatch_uid_del = f"osivault_audit_{target_model_class.__name__}_del"

    post_save.connect(_on_save, sender=target_model_class, weak=False, dispatch_uid=dispatch_uid_save)
    post_delete.connect(_on_delete, sender=target_model_class, weak=False, dispatch_uid=dispatch_uid_del)

    return True
