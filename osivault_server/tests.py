import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.test import TestCase
from rest_framework import status
from rest_framework.test import APIClient

BACKEND_DIR = Path(__file__).resolve().parent.parent


class DeploymentReadinessAndHealthTestCase(TestCase):
    def test_health_and_api_root_endpoints(self):
        client = APIClient()
        for url in ["/", "/api/health", "/api/health/", "/api", "/api/"]:
            res = client.get(url)
            self.assertEqual(res.status_code, status.HTTP_200_OK)
            self.assertEqual(res.data["status"], "HEALTHY")
            self.assertEqual(res.data["namespaces_active"], 7)

    def test_append_slash_disabled_for_nextjs_routes(self):
        self.assertFalse(settings.APPEND_SLASH)

    def test_session_auth_and_audit_middleware_active(self):
        self.assertIn("django.contrib.sessions", settings.INSTALLED_APPS)
        self.assertIn("django.contrib.sessions.middleware.SessionMiddleware", settings.MIDDLEWARE)
        self.assertIn("django.contrib.auth.middleware.AuthenticationMiddleware", settings.MIDDLEWARE)
        self.assertIn("osivault.audit.middleware.OSIVaultAuditMiddleware", settings.MIDDLEWARE)

    def test_wsgi_and_asgi_applications_importable(self):
        from osivault_server.asgi import application as asgi_app
        from osivault_server.wsgi import application as wsgi_app

        self.assertIsNotNone(wsgi_app)
        self.assertIsNotNone(asgi_app)

    def test_neon_database_url_parsing_in_settings(self):
        script = (
            "import json, os; "
            "from django.conf import settings; "
            "print(json.dumps(settings.DATABASES['default'], default=str))"
        )
        env = os.environ.copy()
        env["DATABASE_URL"] = "postgresql://neondb_owner:p%40ss%231@ep-cool-dew-123.us-east-2.aws.neon.tech/neondb?sslmode=require"
        env["DJANGO_SETTINGS_MODULE"] = "osivault_server.settings"
        env["DJANGO_DEBUG"] = "False"
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(BACKEND_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        parsed = __import__("json").loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(parsed["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual(parsed["NAME"], "neondb")
        self.assertEqual(parsed["USER"], "neondb_owner")
        self.assertEqual(parsed["PASSWORD"], "p@ss#1")
        self.assertEqual(parsed["HOST"], "ep-cool-dew-123.us-east-2.aws.neon.tech")
        self.assertEqual(parsed["PORT"], "5432")
        self.assertEqual(parsed["CONN_MAX_AGE"], 300)
        self.assertTrue(parsed["CONN_HEALTH_CHECKS"])
        self.assertEqual(parsed["OPTIONS"]["sslmode"], "require")

    def test_neon_pooler_url_with_channel_binding_disables_server_side_cursors(self):
        script = "import json; from django.conf import settings; print(json.dumps(settings.DATABASES['default'], default=str))"
        env = os.environ.copy()
        env["DATABASE_URL"] = "postgresql://neondb_owner:secret123@ep-test-pooler.c-3.us-west-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
        env["DJANGO_SETTINGS_MODULE"] = "osivault_server.settings"
        proc = subprocess.run([sys.executable, "-c", script], cwd=str(BACKEND_DIR), env=env, capture_output=True, text=True, check=True)
        parsed = __import__("json").loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(parsed["ENGINE"], "django.db.backends.postgresql")
        self.assertTrue(parsed["DISABLE_SERVER_SIDE_CURSORS"])
        self.assertEqual(parsed["OPTIONS"]["sslmode"], "require")

    def test_production_mode_disables_browsable_renderer_and_trusts_frontend_csrf(self):
        script = (
            "import json; "
            "from django.conf import settings; "
            "print(json.dumps({'renderers': settings.REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES'], "
            "'csrf': settings.CSRF_TRUSTED_ORIGINS, 'cors': settings.CORS_ALLOWED_ORIGINS, "
            "'proxy': settings.SECURE_PROXY_SSL_HEADER}))"
        )
        env = os.environ.copy()
        env["DJANGO_SETTINGS_MODULE"] = "osivault_server.settings"
        env["DJANGO_DEBUG"] = "False"
        env["DJANGO_ALLOWED_HOSTS"] = "osivault-api.onrender.com"
        env["FRONTEND_URL"] = "https://osivault-platform.vercel.app/"
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(BACKEND_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        info = __import__("json").loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(info["renderers"], ["rest_framework.renderers.JSONRenderer"])
        self.assertIn("https://osivault-platform.vercel.app", info["cors"])
        self.assertIn("https://osivault-platform.vercel.app", info["csrf"])
        self.assertIn("https://osivault-api.onrender.com", info["csrf"])
        self.assertEqual(info["proxy"], ["HTTP_X_FORWARDED_PROTO", "https"])

    def test_pg_env_vars_and_sqlite_fallback_config(self):
        script = "import json; from django.conf import settings; print(json.dumps(settings.DATABASES['default'], default=str))"
        env_pg = os.environ.copy()
        env_pg.pop("DATABASE_URL", None)
        env_pg["DB_ENGINE"] = "postgresql"
        env_pg["PGDATABASE"] = "custom_db"
        env_pg["PGUSER"] = "custom_user"
        env_pg["PGHOST"] = "db.internal.cloud"
        env_pg["DJANGO_SETTINGS_MODULE"] = "osivault_server.settings"
        proc_pg = subprocess.run([sys.executable, "-c", script], cwd=str(BACKEND_DIR), env=env_pg, capture_output=True, text=True, check=True)
        pg_cfg = __import__("json").loads(proc_pg.stdout.strip().splitlines()[-1])
        self.assertEqual(pg_cfg["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual(pg_cfg["NAME"], "custom_db")
        self.assertEqual(pg_cfg["OPTIONS"]["sslmode"], "require")

        env_sq = os.environ.copy()
        env_sq.pop("DATABASE_URL", None)
        env_sq.pop("DB_ENGINE", None)
        env_sq.pop("PGDATABASE", None)
        env_sq["DJANGO_SETTINGS_MODULE"] = "osivault_server.settings"
        proc_sq = subprocess.run([sys.executable, "-c", script], cwd=str(BACKEND_DIR), env=env_sq, capture_output=True, text=True, check=True)
        sq_cfg = __import__("json").loads(proc_sq.stdout.strip().splitlines()[-1])
        self.assertEqual(sq_cfg["ENGINE"], "django.db.backends.sqlite3")

    def test_unknown_route_returns_404_json_or_not_found(self):
        client = APIClient()
        res = client.get("/api/non-existent-route/")
        self.assertEqual(res.status_code, status.HTTP_404_NOT_FOUND)

    def test_celery_broker_url_overrides_redis_url(self):
        script = "import json; from django.conf import settings; print(json.dumps({'broker': settings.CELERY_BROKER_URL}))"
        env = os.environ.copy()
        env["DJANGO_SETTINGS_MODULE"] = "osivault_server.settings"
        env["REDIS_URL"] = "redis://redis-default:6379/1"
        env["CELERY_BROKER_URL"] = "redis://custom-celery:6379/2"
        proc = subprocess.run([sys.executable, "-c", script], cwd=str(BACKEND_DIR), env=env, capture_output=True, text=True, check=True)
        cfg = __import__("json").loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(cfg["broker"], "redis://custom-celery:6379/2")

    def test_white_noise_and_static_root_configured(self):
        self.assertIn("whitenoise.middleware.WhiteNoiseMiddleware", settings.MIDDLEWARE)
        self.assertTrue(str(settings.STATIC_ROOT).endswith("staticfiles"))


