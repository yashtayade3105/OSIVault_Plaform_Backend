"""
OSIVault Weekly JSON Archive Storage Manager
Maintains cleanly structured week-wise subfolders (Monday 12:00 AM -> Sunday 11:59:59 PM):
  1) backend/data/weekly_news/<week_id>/news_<week_id>.json
  2) backend/data/weekly_ai_solutions/<week_id>/solutions_<week_id>.json
Uses atomic temp-file writes and thread locking to guarantee zero JSON corruption.
"""

import os
import json
import logging
import threading
import uuid
from datetime import datetime, date, time, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

logger = logging.getLogger("osivault.news.weekly_archive")

BACKEND_DIR = Path(__file__).resolve().parent.parent
DATA_ROOT = Path(os.environ.get("OSIVAULT_DATA_DIR", str(BACKEND_DIR / "data")))
WEEKLY_NEWS_DIR = DATA_ROOT / "weekly_news"
WEEKLY_SOLUTIONS_DIR = DATA_ROOT / "weekly_ai_solutions"

_archive_lock = threading.Lock()


def get_week_timezone() -> ZoneInfo:
    tz_name = os.environ.get("NEWS_WEEK_TIMEZONE", "Asia/Kolkata").strip() or "Asia/Kolkata"
    try:
        return ZoneInfo(tz_name)
    except Exception:
        return ZoneInfo("UTC")


def to_week_local_dt(dt: Optional[datetime] = None) -> datetime:
    tz = get_week_timezone()
    if dt is None:
        return datetime.now(tz)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=ZoneInfo("UTC")).astimezone(tz)
    return dt.astimezone(tz)


def compute_monday_sunday_week(target_date: Optional[date] = None) -> Dict[str, Any]:
    """
    Computes exact Monday 12:00 AM -> Sunday 11:59:59 PM weekly slot.
    Python ISO calendar aligns natively with Monday=1 .. Sunday=7.
    """
    tz = get_week_timezone()
    if target_date is None:
        target_date = datetime.now(tz).date()

    # Monday = 0 .. Sunday = 6
    monday = target_date - timedelta(days=target_date.weekday())
    sunday = monday + timedelta(days=6)

    iso_year, iso_week, _ = monday.isocalendar()
    week_id = f"{iso_year}-W{iso_week:02d}"

    week_start_dt = datetime.combine(monday, time(0, 0, 0), tzinfo=tz)
    week_end_dt = datetime.combine(sunday, time(23, 59, 59), tzinfo=tz)
    slot_label = f"{monday.strftime('%a %b %d')} - {sunday.strftime('%a %b %d, %Y')}"

    return {
        "week_id": week_id,
        "iso_year": iso_year,
        "iso_week": iso_week,
        "start_date": monday,
        "end_date": sunday,
        "week_start_dt": week_start_dt,
        "week_end_dt": week_end_dt,
        "timezone": str(tz),
        "date_slot_label": slot_label,
        "week_title": f"Week {iso_week:02d} ({slot_label})",
    }


def get_weekly_news_file_path(week_id: str) -> Path:
    folder = WEEKLY_NEWS_DIR / week_id
    folder.mkdir(parents=True, exist_ok=True)
    return folder / f"news_{week_id}.json"


def get_weekly_solutions_file_path(week_id: str) -> Path:
    folder = WEEKLY_SOLUTIONS_DIR / week_id
    folder.mkdir(parents=True, exist_ok=True)
    return folder / f"solutions_{week_id}.json"


def to_relative_archive_path(p: Path) -> str:
    """Returns a portable POSIX relative path under backend/ for cross-OS DB storage."""
    try:
        return p.resolve().relative_to(BACKEND_DIR.resolve()).as_posix()
    except Exception:
        return p.as_posix()


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}")
    tmp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, path)
    return str(path)


def _article_to_archive_record(item: Dict[str, Any], hour_slot: str, captured_iso: str) -> Dict[str, Any]:
    return {
        "id": item.get("id", ""),
        "title": item.get("title", ""),
        "summary": item.get("summary", ""),
        "category": item.get("category", "Zero-Day CVE"),
        "severity": item.get("severity", "HIGH"),
        "reliabilityScore": item.get("reliabilityScore", 99.5),
        "source": item.get("source", ""),
        "sourceUrl": item.get("sourceUrl", ""),
        "sourceType": item.get("sourceType", "LIVE_INTERNET_FEED"),
        "publishedAt": item.get("timestamp", captured_iso),
        "cve": item.get("cve"),
        "cvssScore": item.get("cvssScore"),
        "mitreId": item.get("mitreId"),
        "mitreTactic": item.get("mitreTactic"),
        "attackVector": item.get("attackVector"),
        "affectedEntities": item.get("affectedEntities", []),
        "isLiveFeed": bool(item.get("isLiveFeed", False)),
        "iocs": item.get("iocs", {}),
        "osivaultDefense": item.get("osivaultDefense", {}),
        "firstCapturedAt": captured_iso,
        "lastCapturedAt": captured_iso,
        "hourlySlotsCaptured": [hour_slot] if hour_slot else [],
    }


def _bootstrap_in_week_db_articles(week_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Loads existing in-week DB articles when initializing a week JSON archive for the first time."""
    try:
        from news.models import CyberThreatArticle
        start_utc = week_info["week_start_dt"].astimezone(ZoneInfo("UTC"))
        end_utc = week_info["week_end_dt"].astimezone(ZoneInfo("UTC"))
        qs = CyberThreatArticle.objects.filter(
            published_at__gte=start_utc,
            published_at__lte=end_utc,
        ).order_by("-published_at")
        captured_iso = to_week_local_dt().isoformat()
        records = []
        for art in qs:
            d = art.to_api_dict()
            records.append(_article_to_archive_record(d, art.hour_slot or "", captured_iso))
        return records
    except Exception:
        return []


def ensure_weekly_news_archive_exists(now_dt: Optional[datetime] = None) -> Dict[str, Any]:
    """Creates the current week's folder & .json archive if not yet initialized."""
    local_now = to_week_local_dt(now_dt)
    week_info = compute_monday_sunday_week(local_now.date())
    json_path = get_weekly_news_file_path(week_info["week_id"])

    with _archive_lock:
        if not json_path.is_file():
            boot_articles = _bootstrap_in_week_db_articles(week_info)
            payload = {
                "schemaVersion": "2.0",
                "weekId": week_info["week_id"],
                "weekTitle": week_info["week_title"],
                "timezone": week_info["timezone"],
                "dateSlotLabel": week_info["date_slot_label"],
                "weekStart": week_info["week_start_dt"].isoformat(),
                "weekEnd": week_info["week_end_dt"].isoformat(),
                "hourlyCyclesRecorded": 1 if boot_articles else 0,
                "totalHourlyCaptures": len(boot_articles),
                "totalUniqueArticles": len(boot_articles),
                "lastUpdated": local_now.isoformat(),
                "hourlySlotHistory": [],
                "articles": boot_articles,
            }
            _atomic_write_json(json_path, payload)

    return {"week_id": week_info["week_id"], "path": str(json_path)}


def append_hourly_news_to_weekly_json(
    raw_news: List[Dict[str, Any]],
    hour_slot: str,
    now_dt: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Updates the active Monday-to-Sunday weekly JSON archive with newly fetched hourly news.
    Deduplicates article payloads by sourceUrl while tracking every hourly drop event cleanly.
    """
    local_now = to_week_local_dt(now_dt)
    week_info = compute_monday_sunday_week(local_now.date())
    week_id = week_info["week_id"]
    json_path = get_weekly_news_file_path(week_id)
    local_hour_key = local_now.strftime("%Y-%m-%d-%H")
    captured_iso = local_now.isoformat()

    with _archive_lock:
        if json_path.is_file():
            try:
                data = json.loads(json_path.read_text(encoding="utf-8"))
            except Exception:
                data = {}
        else:
            boot_articles = _bootstrap_in_week_db_articles(week_info)
            data = {
                "schemaVersion": "2.0",
                "weekId": week_id,
                "weekTitle": week_info["week_title"],
                "timezone": week_info["timezone"],
                "dateSlotLabel": week_info["date_slot_label"],
                "weekStart": week_info["week_start_dt"].isoformat(),
                "weekEnd": week_info["week_end_dt"].isoformat(),
                "hourlyCyclesRecorded": 0,
                "totalHourlyCaptures": 0,
                "hourlySlotHistory": [],
                "articles": boot_articles,
            }

        existing_articles: List[Dict[str, Any]] = data.get("articles", [])
        by_url: Dict[str, Dict[str, Any]] = {
            a.get("sourceUrl"): a for a in existing_articles if a.get("sourceUrl")
        }

        cycle_ids: List[str] = []
        for item in raw_news:
            s_url = (item.get("sourceUrl") or "").strip()
            if not s_url:
                continue
            cycle_ids.append(item.get("id", s_url))

            if s_url in by_url:
                rec = by_url[s_url]
                rec["lastCapturedAt"] = captured_iso
                slots = rec.get("hourlySlotsCaptured") or []
                if local_hour_key not in slots:
                    slots.append(local_hour_key)
                rec["hourlySlotsCaptured"] = slots[-168:]
            else:
                new_rec = _article_to_archive_record(item, local_hour_key, captured_iso)
                by_url[s_url] = new_rec
                existing_articles.append(new_rec)

        slot_history: List[Dict[str, Any]] = data.get("hourlySlotHistory", [])
        # Record distinct hourly slot capture without bloating same-minute syncs
        if not any(h.get("hourSlot") == local_hour_key for h in slot_history):
            slot_history.append({
                "hourSlot": local_hour_key,
                "serverHourSlot": hour_slot,
                "capturedAt": captured_iso,
                "count": len(cycle_ids),
                "articleIds": cycle_ids[:20],
            })
            data["hourlyCyclesRecorded"] = len(slot_history)
            data["totalHourlyCaptures"] = int(data.get("totalHourlyCaptures", 0)) + len(cycle_ids)

        data["schemaVersion"] = "2.0"
        data["weekId"] = week_id
        data["weekTitle"] = week_info["week_title"]
        data["timezone"] = week_info["timezone"]
        data["dateSlotLabel"] = week_info["date_slot_label"]
        data["weekStart"] = week_info["week_start_dt"].isoformat()
        data["weekEnd"] = week_info["week_end_dt"].isoformat()
        data["hourlySlotHistory"] = slot_history[-200:]
        data["articles"] = sorted(
            existing_articles,
            key=lambda x: (bool(x.get("isLiveFeed", False)), x.get("publishedAt", "")),
            reverse=True,
        )
        data["totalUniqueArticles"] = len(data["articles"])
        data["lastUpdated"] = captured_iso

        saved_path = _atomic_write_json(json_path, data)

    return {
        "week_id": week_id,
        "path": saved_path,
        "unique_articles": data["totalUniqueArticles"],
        "hourly_captures": data["totalHourlyCaptures"],
    }


def read_weekly_news_json(week_id: str, week_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Reads a week's JSON archive; falls back cleanly to DB query if archive file is absent."""
    json_path = WEEKLY_NEWS_DIR / week_id / f"news_{week_id}.json"
    if json_path.is_file():
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            data["_jsonPath"] = str(json_path)
            return data
        except Exception as exc:
            logger.warning("Failed reading weekly news JSON %s: %s", json_path, exc)

    # Synthesize archive view cleanly from DB articles if JSON wasn't present yet
    info = week_info or compute_monday_sunday_week()
    boot = _bootstrap_in_week_db_articles(info)
    return {
        "schemaVersion": "2.0",
        "weekId": week_id,
        "weekTitle": info["week_title"],
        "dateSlotLabel": info["date_slot_label"],
        "totalHourlyCaptures": len(boot),
        "totalUniqueArticles": len(boot),
        "articles": boot,
        "_jsonPath": str(json_path),
    }


def save_weekly_solutions_json(analysis_dict: Dict[str, Any]) -> str:
    """Persists Top-20 AI Solutions dossier JSON into week-wise subfolder atomically."""
    week_id = analysis_dict.get("weekId") or compute_monday_sunday_week()["week_id"]
    out_path = get_weekly_solutions_file_path(week_id)
    with _archive_lock:
        return _atomic_write_json(out_path, analysis_dict)
