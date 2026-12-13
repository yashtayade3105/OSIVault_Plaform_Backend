"""
WSGI config for osivault_server project.

It exposes the WSGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/6.1/howto/deployment/wsgi/
"""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'osivault_server.settings')

application = get_wsgi_application()

# Pre-load URLconf & view modules on the main thread before Gunicorn gthread workers accept HTTP requests
try:
    from django.urls import get_resolver

    _ = get_resolver().url_patterns
except Exception:
    pass
