"""
OSIVault 1-Line Audit Signal Auto-Registration
"""
from typing import Type, Optional
from django.db.models.signals import pre_save, post_save, post_delete
from django.forms.models import model_to_dict
from osivault.audit.models import OSIVaultAuditLog
from osivault.audit.operations import append
from osivault.audit.middleware import get_current_actor, get_current_tenant


def _snapshot_instance(instance) -> dict:
    try:
        data = model_to_dict(instance)
        return {
            k: str(v) if not isinstance(v, (int, float, bool, str, dict, list, type(None))) else v
            for k, v in data.items()
        }
    except Exception:
        return {"pk": str(getattr(instance, "pk", ""))}


def register_audit_signal(
    target_model_class,
    audit_model_class: Type[OSIVaultAuditLog] = OSIVaultAuditLog,
    central_audit_model_class: Optional[Type[OSIVaultAuditLog]] = None,
    tenant_name: Optional[str] = None,
    actor_field: str = "updated_by",
):
    """
    1-Line Registration: Automatically captures CREATE, UPDATE (with pre-save diff),
    and DELETE events on target_model_class and writes Merkle-chained audit logs.
    """
    if getattr(audit_model_class._meta, "abstract", False):
        try:
            from osivault.webauthn.models import OSIVaultWebAuthnAuditLog
            audit_model_class = OSIVaultWebAuthnAuditLog
        except Exception:
            pass

    resource_type = target_model_class.__name__

    def _on_pre_save(sender, instance, **kwargs):
        if kwargs.get("raw"):
            return
        instance._osivault_pre_save_snapshot = {}
        if instance.pk is not None:
            existing = target_model_class._default_manager.filter(pk=instance.pk).first()
            if existing is not None:
                instance._osivault_pre_save_snapshot = _snapshot_instance(existing)

    def _append_targets(actor: str, tenant: str, resource_id: str, action: str, old_vals: dict, new_vals: dict):
        append(
            model_class=audit_model_class,
            actor=actor,
            tenant=tenant,
            resource_type=resource_type,
            resource_id=resource_id,
            action=action,
            old_values=old_vals,
            new_values=new_vals,
        )
        if central_audit_model_class is not None and central_audit_model_class is not audit_model_class:
            append(
                model_class=central_audit_model_class,
                actor=actor,
                tenant=tenant,
                resource_type=resource_type,
                resource_id=resource_id,
                action=action,
                old_values=old_vals,
                new_values=new_vals,
            )

    def _on_save(sender, instance, created, **kwargs):
        if kwargs.get("raw"):
            return
        actor = str(getattr(instance, actor_field, None) or get_current_actor())
        tenant = str(tenant_name or get_current_tenant())
        resource_id = str(instance.pk)
        clean_data = _snapshot_instance(instance)
        old_data = {} if created else (getattr(instance, "_osivault_pre_save_snapshot", None) or {})
        action = "CREATE" if created else "UPDATE"
        _append_targets(actor, tenant, resource_id, action, old_data, clean_data)

    def _on_delete(sender, instance, **kwargs):
        actor = str(getattr(instance, actor_field, None) or get_current_actor())
        tenant = str(tenant_name or get_current_tenant())
        resource_id = str(instance.pk)
        clean_data = _snapshot_instance(instance)
        _append_targets(actor, tenant, resource_id, "DELETE", clean_data, {})

    dispatch_uid_pre = f"osivault_audit_{target_model_class.__name__}_presave"
    dispatch_uid_save = f"osivault_audit_{target_model_class.__name__}_save"
    dispatch_uid_del = f"osivault_audit_{target_model_class.__name__}_del"

    pre_save.connect(_on_pre_save, sender=target_model_class, weak=False, dispatch_uid=dispatch_uid_pre)
    post_save.connect(_on_save, sender=target_model_class, weak=False, dispatch_uid=dispatch_uid_save)
    post_delete.connect(_on_delete, sender=target_model_class, weak=False, dispatch_uid=dispatch_uid_del)

    return True
