"""
Django settings for OSIVault Enterprise Security System Backend
Powered by Django REST Framework v3.15 + Python 3.13
"""

from pathlib import Path
import os
import sys

BASE_DIR = Path(__file__).resolve().parent.parent

# Load backend/.env locally if present (explicit environment variables still take precedence)
_dotenv_path = BASE_DIR / '.env'
if _dotenv_path.is_file():
    try:
        for _raw_line in _dotenv_path.read_text(encoding='utf-8').splitlines():
            _line = _raw_line.strip()
            if not _line or _line.startswith('#') or '=' not in _line:
                continue
            _k, _v = _line.split('=', 1)
            _k = _k.strip()
            _v = _v.strip().strip('"').strip("'")
            if _k and _k not in os.environ:
                os.environ[_k] = _v
    except Exception:
        pass

# Ensure the osivault package can be imported directly
sys.path.insert(0, str(BASE_DIR))

SECRET_KEY = os.environ.get(
    'DJANGO_SECRET_KEY',
    'django-insecure-osivault-sovereign-zero-trust-core-key-2026',
)

DEBUG = os.environ.get('DJANGO_DEBUG', 'True').lower() in ('true', '1', 'yes')

_env_hosts = os.environ.get('DJANGO_ALLOWED_HOSTS', '').strip()
ALLOWED_HOSTS = [h.strip() for h in _env_hosts.split(',') if h.strip()] if _env_hosts else ['*']

# Application definition
INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.staticfiles',
    
    # Third party apps
    'rest_framework',
    'corsheaders',
    
    # OSIVault Local Apps
    'news',
    'avatar',
    'osivault.audit',
    'osivault.auth',
    'osivault.sftp',
    'osivault.webauthn',
    'edi_vault',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'osivault.audit.middleware.OSIVaultAuditMiddleware',
]

try:
    import whitenoise  # noqa: F401
    MIDDLEWARE.insert(2, 'whitenoise.middleware.WhiteNoiseMiddleware')
except ImportError:
    pass

# Production reverse-proxy HTTPS hardening when DJANGO_DEBUG=False
if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_CONTENT_TYPE_NOSNIFF = True
    SECURE_HSTS_SECONDS = int(os.environ.get('DJANGO_HSTS_SECONDS', '31536000'))
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True
    if os.environ.get('DJANGO_SECURE_SSL_REDIRECT', 'False').lower() in ('true', '1', 'yes'):
        SECURE_SSL_REDIRECT = True

ROOT_URLCONF = 'osivault_server.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
            ],
        },
    },
]

WSGI_APPLICATION = 'osivault_server.wsgi.application'
ASGI_APPLICATION = 'osivault_server.asgi.application'

# Database configuration: supports Neon/Managed PostgreSQL via DATABASE_URL or PG*, falling back to WAL SQLite
_database_url = os.environ.get('DATABASE_URL', '').strip()
if _database_url.startswith(('postgres://', 'postgresql://')):
    from urllib.parse import urlparse, parse_qs, unquote
    _parsed_db = urlparse(_database_url)
    _db_query = parse_qs(_parsed_db.query)
    _sslmode = _db_query.get('sslmode', [None])[0] or os.environ.get('PGSSLMODE', '').strip()
    if not _sslmode and (_parsed_db.hostname or '').endswith('.neon.tech'):
        _sslmode = 'require'
    _pg_host = _parsed_db.hostname or '127.0.0.1'
    _pg_options = {'sslmode': _sslmode} if _sslmode else {}
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': _parsed_db.path.lstrip('/') or 'neondb',
            'USER': unquote(_parsed_db.username or ''),
            'PASSWORD': unquote(_parsed_db.password or ''),
            'HOST': _pg_host,
            'PORT': str(_parsed_db.port or 5432),
            'CONN_MAX_AGE': 300,
            'CONN_HEALTH_CHECKS': True,
            **({'DISABLE_SERVER_SIDE_CURSORS': True} if '-pooler' in _pg_host else {}),
            **({'OPTIONS': _pg_options} if _pg_options else {}),
        }
    }
elif os.environ.get('DB_ENGINE', '').lower() == 'postgresql' or os.environ.get('PGDATABASE'):
    _pg_host = os.environ.get('PGHOST', '127.0.0.1')
    _sslmode = os.environ.get('PGSSLMODE', '').strip() or ('require' if _pg_host not in ('127.0.0.1', 'localhost') else '')
    _pg_options = {'sslmode': _sslmode} if _sslmode else {}
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': os.environ.get('PGDATABASE', 'osivault_db'),
            'USER': os.environ.get('PGUSER', 'postgres'),
            'PASSWORD': os.environ.get('PGPASSWORD', ''),
            'HOST': _pg_host,
            'PORT': os.environ.get('PGPORT', '5432'),
            'CONN_MAX_AGE': 300,
            'CONN_HEALTH_CHECKS': True,
            **({'OPTIONS': _pg_options} if _pg_options else {}),
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': Path(os.environ.get('SQLITE_DB_PATH', str(BASE_DIR / 'db.sqlite3'))),
            'OPTIONS': {
                'timeout': 30,
            },
        }
    }

# REST Framework Configuration
REST_FRAMEWORK = {
    'DEFAULT_RENDERER_CLASSES': (
        ['rest_framework.renderers.JSONRenderer', 'rest_framework.renderers.BrowsableAPIRenderer']
        if DEBUG
        else ['rest_framework.renderers.JSONRenderer']
    ),
    'DEFAULT_PARSER_CLASSES': [
        'rest_framework.parsers.JSONParser',
        'rest_framework.parsers.FormParser',
        'rest_framework.parsers.MultiPartParser',
    ],
    'UNAUTHENTICATED_USER': None,
}

# Do not force trailing slash (matches Next.js /api/news pattern)
APPEND_SLASH = False

# Cross-Origin Resource Sharing (CORS) Configuration
CORS_ALLOW_ALL_ORIGINS = os.environ.get('CORS_ALLOW_ALL_ORIGINS', 'True').lower() in ('true', '1', 'yes')
CORS_ALLOW_CREDENTIALS = True
_frontend_url = os.environ.get('FRONTEND_URL', '').strip().rstrip('/')
CORS_ALLOWED_ORIGINS = [
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:8000',
    'http://127.0.0.1:8000',
]
if _frontend_url and _frontend_url not in CORS_ALLOWED_ORIGINS:
    CORS_ALLOWED_ORIGINS.append(_frontend_url)
CSRF_TRUSTED_ORIGINS = [
    origin for origin in CORS_ALLOWED_ORIGINS
    if origin.startswith(('http://', 'https://'))
]
if not DEBUG:
    for _host in ALLOWED_HOSTS:
        if _host and _host != '*':
            _clean_host = _host.lstrip('.')
            _https_origin = f'https://{_clean_host}'
            if _https_origin not in CSRF_TRUSTED_ORIGINS:
                CSRF_TRUSTED_ORIGINS.append(_https_origin)
CORS_ALLOW_HEADERS = [
    'accept',
    'accept-encoding',
    'authorization',
    'content-type',
    'dnt',
    'origin',
    'user-agent',
    'x-csrftoken',
    'x-requested-with',
    'x-osivault-client',
    'x-osivault-admin-token',
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'
SERVER_VAULT_DIRECTORY = os.environ.get('OSIVAULT_SFTP_DIRECTORY', str(BASE_DIR / 'media' / 'Server_Directory'))
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Celery Distributed Worker & Beat Configuration (Redis in production; falls back cleanly if unused)
CELERY_BROKER_URL = (
    os.environ.get('CELERY_BROKER_URL', '').strip()
    or os.environ.get('REDIS_URL', '').strip()
    or 'redis://127.0.0.1:6379/0'
)
CELERY_RESULT_BACKEND = os.environ.get('CELERY_RESULT_BACKEND', CELERY_BROKER_URL).strip() or CELERY_BROKER_URL
CELERY_TIMEZONE = os.environ.get('NEWS_WEEK_TIMEZONE', 'Asia/Kolkata').strip() or 'Asia/Kolkata'
CELERY_ENABLE_UTC = False
CELERY_ACCEPT_CONTENT = ['json']
CELERY_TASK_SERIALIZER = 'json'
CELERY_RESULT_SERIALIZER = 'json'
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_TASK_TRACK_STARTED = True
