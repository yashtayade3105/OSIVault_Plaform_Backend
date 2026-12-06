"""
osivault.audit: Keyed, chained, tamper-evident audit records.
"""

def __getattr__(name):
    if name in {"append", "verify_entry", "verify_chain", "rotate_key", "checkpoint", "verify_checkpoint", "AuditVerificationReport", "CheckpointVerificationReport"}:
        from osivault.audit import operations
        return getattr(operations, name)
    if name in {"AuditError", "ImmutabilityError", "ConfigurationError", "AllowlistError"}:
        from osivault.audit import crypto
        return getattr(crypto, name)
    if name in {"OSIVaultAuditMiddleware", "get_current_actor", "get_current_tenant"}:
        from osivault.audit import middleware
        return getattr(middleware, name)
    if name == "register_audit_signal":
        from osivault.audit.signals import register_audit_signal
        return register_audit_signal
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")


__all__ = [
    "append",
    "verify_entry",
    "verify_chain",
    "rotate_key",
    "checkpoint",
    "verify_checkpoint",
    "AuditVerificationReport",
    "CheckpointVerificationReport",
    "AuditError",
    "ImmutabilityError",
    "ConfigurationError",
    "AllowlistError",
    "OSIVaultAuditMiddleware",
    "register_audit_signal",
    "get_current_actor",
    "get_current_tenant",
]
