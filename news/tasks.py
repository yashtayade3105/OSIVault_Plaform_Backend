"""
Celery Tasks for OSIVault Cyber Threat Intelligence & Weekly AI Synthesis.
All tasks are idempotent, safe against duplicate concurrent execution, and retry
automatically on transient network timeouts.
"""

import logging
from typing import Any, Dict, Optional

try:
    from celery import shared_task
except ImportError:
    def shared_task(*dargs, **dkwargs):
        def _decorator(fn):
            return fn
        return _decorator

logger = logging.getLogger("osivault.news.tasks")


@shared_task(
    bind=True,
    name="news.tasks.fetch_hourly_cyber_news_task",
    max_retries=3,
    default_retry_delay=30,
    soft_time_limit=120,
    time_limit=150,
    acks_late=True,
)
def fetch_hourly_cyber_news_task(self=None, force_refresh: bool = True) -> Dict[str, Any]:
    """Fetches the current hour's exact 20 brand-new unseen articles across 317 sources."""
    try:
        from news.feed_service import get_hourly_cyber_news_batch

        batch = get_hourly_cyber_news_batch(force_refresh=force_refresh)
        counts = batch.get("counts", {})
        automation = batch.get("automation", {})
        result = {
            "status": "ok",
            "hourSlot": automation.get("latestHourSlot", ""),
            "window": automation.get("currentWindow", ""),
            "newThisHourCount": counts.get("newThisHourCount", 0),
            "totalStoredInDatabase": counts.get("totalStoredInDatabase", 0),
        }
        logger.info("Celery hourly news fetch complete: %s", result)
        return result
    except Exception as exc:
        logger.warning("Celery hourly news fetch error: %s", exc)
        if self is not None and getattr(self, "request", None) and self.request.retries < self.max_retries:
            raise self.retry(exc=exc)
        raise


@shared_task(
    bind=True,
    name="news.tasks.ensure_current_hour_quota_task",
    max_retries=2,
    default_retry_delay=20,
    soft_time_limit=120,
    time_limit=150,
    acks_late=True,
)
def ensure_current_hour_quota_task(self=None) -> Dict[str, Any]:
    """
    Lightweight self-healing quota watchdog: verifies the active local hour slot
    holds 20 articles and only triggers ingestion when missing.
    """
    try:
        from news.models import CyberThreatArticle
        from news.weekly_archive import to_week_local_dt
        from news.feed_service import get_hourly_cyber_news_batch

        now_local = to_week_local_dt()
        hour_slot = f"{now_local.year}-{now_local.month:02d}-{now_local.day:02d}-{now_local.hour:02d}"
        in_slot = CyberThreatArticle.objects.filter(hour_slot=hour_slot).count()
        if in_slot >= 20:
            return {
                "status": "SATISFIED",
                "hourSlot": hour_slot,
                "inSlotCount": in_slot,
            }

        batch = get_hourly_cyber_news_batch(force_refresh=True)
        return {
            "status": "TOPPED_UP",
            "hourSlot": hour_slot,
            "previousCount": in_slot,
            "newThisHourCount": batch.get("counts", {}).get("newThisHourCount", 0),
            "totalStoredInDatabase": batch.get("counts", {}).get("totalStoredInDatabase", 0),
        }
    except Exception as exc:
        logger.warning("Celery quota watchdog error: %s", exc)
        if self is not None and getattr(self, "request", None) and self.request.retries < self.max_retries:
            raise self.retry(exc=exc)
        raise


@shared_task(
    bind=True,
    name="news.tasks.run_monday_weekly_ai_pipeline_task",
    max_retries=3,
    default_retry_delay=60,
    soft_time_limit=300,
    time_limit=360,
    acks_late=True,
)
def run_monday_weekly_ai_pipeline_task(self=None) -> Dict[str, Any]:
    """
    Executes the Monday 00:01 AM weekly Top-20 AI synthesis & JSON archive pipeline.
    Strictly protected by DB claim locks and is_ai_processed anti-reprocess guard.
    """
    try:
        from news.models import WeeklyThreatAnalysis
        from news.weekly_service import (
            generate_weekly_analysis_report,
            run_monday_weekly_ai_pipeline,
        )

        pipeline_res = run_monday_weekly_ai_pipeline()
        if not WeeklyThreatAnalysis.objects.filter(is_ai_processed=True).exists():
            generate_weekly_analysis_report(force_regenerate=False)
            pipeline_res["bootstrappedInitialWeek"] = True
        return pipeline_res
    except Exception as exc:
        logger.warning("Celery Monday AI pipeline error: %s", exc)
        if self is not None and getattr(self, "request", None) and self.request.retries < self.max_retries:
            raise self.retry(exc=exc)
        raise


@shared_task(
    bind=True,
    name="news.tasks.regenerate_weekly_analysis_task",
    max_retries=2,
    default_retry_delay=30,
    soft_time_limit=300,
    time_limit=360,
    acks_late=True,
)
def regenerate_weekly_analysis_task(self=None, week_id: Optional[str] = None) -> Dict[str, Any]:
    """Asynchronous task wrapper for explicit admin weekly Top-20 AI re-synthesis."""
    try:
        from news.weekly_service import generate_weekly_analysis_report

        analysis = generate_weekly_analysis_report(week_id=week_id, force_regenerate=True)
        return {
            "status": "COMPLETED",
            "weekId": analysis.week_id,
            "totalThreatsAnalyzed": analysis.total_threats_analyzed,
            "aiModelName": analysis.ai_model_name,
        }
    except Exception as exc:
        logger.warning("Celery weekly regeneration error: %s", exc)
        if self is not None and getattr(self, "request", None) and self.request.retries < self.max_retries:
            raise self.retry(exc=exc)
        raise
