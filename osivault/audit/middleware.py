"""
OSIVault Audit Thread-Local Middleware
Captures request.user (actor) and X-Tenant-ID header (tenant) automatically.
"""
import threading

_thread_locals = threading.local()


def get_current_actor() -> str:
    """Returns the current request actor or 'system' fallback."""
    return getattr(_thread_locals, "actor", "system")


def get_current_tenant() -> str:
    """Returns the current request tenant or 'default' fallback."""
    return getattr(_thread_locals, "tenant", "default")


class OSIVaultAuditMiddleware:
    """
    Middleware that captures authenticated user and tenant headers
    into thread-local storage for transparent Merkle audit logging.
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        actor = "system"
        if hasattr(request, "user") and request.user and getattr(request.user, "is_authenticated", False):
            actor = getattr(request.user, "username", str(request.user.pk))
        elif hasattr(request, "user") and request.user:
            actor = str(request.user)

        tenant = request.headers.get("X-Tenant-ID", request.META.get("HTTP_X_TENANT_ID", "default"))

        _thread_locals.actor = actor
        _thread_locals.tenant = tenant

        try:
            response = self.get_response(request)
        finally:
            _thread_locals.actor = "system"
            _thread_locals.tenant = "default"

        return response
