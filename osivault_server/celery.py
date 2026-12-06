"""
OSIVault Celery Application & Beat Schedule Configuration.
Handles distributed, non-blocking execution of:
  1. Hourly 20-article live cyber threat ingestion across 317 sources (XX:00 local TZ + self-healing checks)
  2. Monday 00:01 AM weekly AI Top-20 threat synthesis + solution JSON generation
"""

import os
from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_ready

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "osivault_server.settings")

app = Celery("osivault_server")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()

app.conf.beat_schedule = {
    "osivault-hourly-cyber-news-fetch": {
        "task": "news.tasks.fetch_hourly_cyber_news_task",
        "schedule": crontab(minute=0),
        "kwargs": {"force_refresh": True},
    },
    "osivault-hourly-quota-watchdog": {
        "task": "news.tasks.ensure_current_hour_quota_task",
        "schedule": crontab(minute="5,20,35,50"),
    },
    "osivault-monday-weekly-ai-solutions": {
        "task": "news.tasks.run_monday_weekly_ai_pipeline_task",
        "schedule": crontab(minute=1, hour=0, day_of_week="mon"),
    },
    "osivault-weekly-ai-catchup": {
        "task": "news.tasks.run_monday_weekly_ai_pipeline_task",
        "schedule": crontab(minute=2),
    },
}


@worker_ready.connect
def _bootstrap_on_worker_ready(sender=None, **kwargs):
    """Triggers immediate quota verification & missed-Monday recovery on Celery boot."""
    try:
        from news.tasks import ensure_current_hour_quota_task, run_monday_weekly_ai_pipeline_task
        ensure_current_hour_quota_task.delay()
        run_monday_weekly_ai_pipeline_task.delay()
    except Exception:
        pass
