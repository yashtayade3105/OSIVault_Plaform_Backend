"""
Exposes Celery application cleanly for `celery -A osivault_server worker` and Beat.
"""

try:
    from .celery import app as celery_app
except ImportError:
    celery_app = None

__all__ = ("celery_app",)
