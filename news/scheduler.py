"""
OSIVault Cyber Threat Intelligence Autonomous Scheduler Daemon.
Continuously runs in a daemonized background thread inside the Django process
(compatible with Django runserver, Gunicorn, Uvicorn, Docker, and VPS deployments).
Uses database-level cross-worker coordination so multi-worker deployments never collide.
"""

import time
import threading
import logging
from datetime import datetime, timezone

logger = logging.getLogger("osivault.news.scheduler")

_daemon_thread = None
_daemon_started = False
_daemon_lock = threading.Lock()
_daemon_stats = {
    "started_at": None,
    "last_sync": None,
    "next_sync": None,
    "total_syncs": 0,
    "last_status": "IDLE",
    "last_items_count": 0,
    "current_hour_slot": "",
}


def get_daemon_stats() -> dict:
    """Returns real-time telemetry from the autonomous background daemon."""
    return dict(_daemon_stats)


def _compute_quarter_slot(dt: datetime) -> str:
    return f"{dt.year}-{dt.month:02d}-{dt.day:02d}-{dt.hour:02d}-q{dt.minute // 15}"


def _was_recently_synced(min_interval_seconds: int = 45, target_hour_slot: str = "") -> bool:
    """
    Checks CyberThreatArticle & ThreatIngestionLog across all Gunicorn/WSGI workers so
    two workers never collide on the same hour, while ensuring each hour accumulates a
    full 20-article fresh batch and triggers cleanly at every hour rollover.
    """
    try:
        from news.models import CyberThreatArticle, ThreatIngestionLog
        if target_hour_slot:
            return CyberThreatArticle.objects.filter(hour_slot=target_hour_slot).count() >= 20
        return ThreatIngestionLog.objects.filter(
            status="SUCCESS",
            timestamp__gte=datetime.now(timezone.utc).replace(microsecond=0) - __import__("datetime").timedelta(seconds=min_interval_seconds),
        ).exists()
    except Exception:
        return False


def _ensure_weekly_report_fresh(force_on_breaking: bool = False) -> None:
    """
    Runs the Monday-to-Sunday weekly lifecycle check:
      - Ensures the active Monday-Sunday news JSON folder & file is initialized.
      - Runs the Monday 00:01 AM AI pipeline once for any unlocked completed prior week.
      - Bootstraps an initial AI briefing only if the weekly inbox has zero locked weeks.
    """
    try:
        from news.weekly_service import (
            run_monday_weekly_ai_pipeline,
            generate_weekly_analysis_report,
            trigger_weekly_ai_refresh_async,
        )
        from news.models import WeeklyThreatAnalysis

        run_monday_weekly_ai_pipeline()
        if force_on_breaking:
            trigger_weekly_ai_refresh_async(force_regenerate=False)
        elif not WeeklyThreatAnalysis.objects.filter(is_ai_processed=True).exists():
            generate_weekly_analysis_report(force_regenerate=False)
    except Exception as exc:
        logger.warning(f"[HOURLY-AUTONOMOUS-DAEMON] Weekly report sync check warning: {exc}")


def _daemon_worker():
    """
    Background worker loop aligned to configured local timezone (e.g. Asia/Kolkata).
    Runs an immediate sync on startup if current hour has < 20 articles, then monitors
    clock every 10 seconds to ingest 20 brand-new unseen articles right on every hour tick.
    """
    global _daemon_stats
    # Yield briefly so WSGI/URLConf main-thread initialization finishes cleanly without import lock contention
    time.sleep(3)
    from news.weekly_archive import to_week_local_dt

    logger.info("[HOURLY-AUTONOMOUS-DAEMON] Starting OSIVault Threat Intelligence Scheduler...")
    boot_local = to_week_local_dt()
    _daemon_stats["started_at"] = boot_local.isoformat()
    _daemon_stats["last_status"] = "INITIALIZING"
    last_processed_slot = _compute_quarter_slot(boot_local)
    last_monday_check_minute = ""
    boot_hour_slot = f"{boot_local.year}-{boot_local.month:02d}-{boot_local.day:02d}-{boot_local.hour:02d}"

    # Initial boot sync (runs live ingestion if this hour slot has fewer than 20 articles)
    try:
        from news.feed_service import get_hourly_cyber_news_batch
        should_force = not _was_recently_synced(min_interval_seconds=120, target_hour_slot=boot_hour_slot)
        res = get_hourly_cyber_news_batch(force_refresh=should_force)
        now_local = to_week_local_dt()
        _daemon_stats["last_sync"] = now_local.isoformat()
        _daemon_stats["total_syncs"] += 1
        _daemon_stats["last_status"] = "ACTIVE"
        _daemon_stats["last_items_count"] = len(res.get("news", []))
        _daemon_stats["current_hour_slot"] = res.get("automation", {}).get("hourSlot", "")
        _ensure_weekly_report_fresh()
        logger.info(
            f"[HOURLY-AUTONOMOUS-DAEMON] Boot sync ready (force={should_force}): "
            f"{len(res.get('news', []))} active articles."
        )
    except Exception as exc:
        logger.error(f"[HOURLY-AUTONOMOUS-DAEMON] Boot sync warning: {exc}")
        _daemon_stats["last_status"] = f"WARN: {exc}"

    while True:
        try:
            time.sleep(10)
            now_local = to_week_local_dt()
            current_slot = _compute_quarter_slot(now_local)

            seconds_to_next_hour = (59 - now_local.minute) * 60 + (60 - now_local.second)
            _daemon_stats["next_sync"] = now_local.timestamp() + seconds_to_next_hour

            # Precision Monday 00:01 AM local-time pipeline check (runs at most once per minute)
            minute_key = f"{now_local.year}-{now_local.month:02d}-{now_local.day:02d}-{now_local.hour:02d}:{now_local.minute:02d}"
            if minute_key != last_monday_check_minute:
                last_monday_check_minute = minute_key
                _ensure_weekly_report_fresh()

            hour_slot_key = f"{now_local.year}-{now_local.month:02d}-{now_local.day:02d}-{now_local.hour:02d}"
            slot_satisfied = _was_recently_synced(min_interval_seconds=3500, target_hour_slot=hour_slot_key)

            if current_slot != last_processed_slot or not slot_satisfied:
                if slot_satisfied:
                    last_processed_slot = current_slot
                    _daemon_stats["last_sync"] = now_local.isoformat()
                    _daemon_stats["last_status"] = "ACTIVE"
                    _daemon_stats["current_hour_slot"] = hour_slot_key
                    continue

                logger.info(f"[HOURLY-AUTONOMOUS-DAEMON] Ingestion cadence triggered for hour slot {hour_slot_key}...")
                _daemon_stats["last_status"] = "SYNCING"

                from news.feed_service import get_hourly_cyber_news_batch
                batch = get_hourly_cyber_news_batch(force_refresh=True)
                _ensure_weekly_report_fresh()

                last_processed_slot = current_slot
                _daemon_stats["last_sync"] = to_week_local_dt().isoformat()
                _daemon_stats["total_syncs"] += 1
                _daemon_stats["last_status"] = "ACTIVE"
                _daemon_stats["last_items_count"] = len(batch.get("news", []))
                _daemon_stats["current_hour_slot"] = batch.get("automation", {}).get("hourSlot", "")

                logger.info(
                    f"[HOURLY-AUTONOMOUS-DAEMON] Successfully synced 20-article batch for slot {hour_slot_key}. "
                    f"Total stored: {len(batch.get('news', []))} items."
                )
        except Exception as exc:
            logger.error(f"[HOURLY-AUTONOMOUS-DAEMON] Loop error: {exc}")
            _daemon_stats["last_status"] = f"ERROR: {exc}"
            time.sleep(30)


def start_hourly_threat_intelligence_daemon():
    """Starts the singleton autonomous background daemon thread."""
    global _daemon_thread, _daemon_started
    with _daemon_lock:
        if _daemon_started:
            return
        _daemon_started = True
        _daemon_thread = threading.Thread(
            target=_daemon_worker,
            daemon=True,
            name="OSIVault-Hourly-Threat-Daemon",
        )
        _daemon_thread.start()
        logger.info("[HOURLY-AUTONOMOUS-DAEMON] Background daemon thread launched.")
