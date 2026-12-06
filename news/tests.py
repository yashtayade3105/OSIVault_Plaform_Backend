from datetime import date, datetime
import tempfile
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo
from django.test import TestCase
from rest_framework.test import APIClient
from rest_framework import status
from news.feed_service import get_hourly_cyber_news_batch, clean_url, clean_html
from news.models import CyberThreatArticle, ThreatIngestionLog, WeeklyThreatAnalysis
from news.weekly_archive import (
    append_hourly_news_to_weekly_json,
    read_weekly_news_json,
)
from news.weekly_service import (
    compute_week_info,
    generate_weekly_analysis_report,
    run_monday_weekly_ai_pipeline,
)


class NewsFeedServiceTestCase(TestCase):
    def test_url_and_html_cleaning(self):
        dirty_url = "<![CDATA[https://www.darkreading.com/attack-report]]>"
        self.assertEqual(clean_url(dirty_url), "https://www.darkreading.com/attack-report")

        dirty_html = "<p>Critical breach at &quot;Acme Corp&quot;<![CDATA[ leaked 50k SSNs ]]></p>"
        cleaned = clean_html(dirty_html)
        self.assertIn("Critical breach at \"Acme Corp\"", cleaned)
        self.assertNotIn("<![CDATA[", cleaned)

    def test_news_feed_batch_generation(self):
        feed_data = get_hourly_cyber_news_batch(force_refresh=True)
        self.assertIn("news", feed_data)
        self.assertIn("counts", feed_data)
        self.assertIn("automation", feed_data)
        self.assertGreaterEqual(len(feed_data["news"]), 20)
        self.assertEqual(feed_data["automation"]["cronStatus"], "ACTIVE")

    def test_news_api_endpoint(self):
        client = APIClient()
        response = client.get("/api/news/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["status"], "success")
        self.assertGreaterEqual(len(response.data["news"]), 20)

    def test_news_api_filtering_by_severity(self):
        client = APIClient()
        response = client.get("/api/news/?severity=CRITICAL")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for item in response.data["news"]:
            self.assertEqual(item["severity"], "CRITICAL")


class CyberThreatDatabasePersistenceTestCase(TestCase):
    def setUp(self):
        # Trigger ingestion to persist batch in test database
        get_hourly_cyber_news_batch(force_refresh=True)

    def test_articles_are_persisted_in_database(self):
        count = CyberThreatArticle.objects.count()
        self.assertGreaterEqual(count, 20)

    def test_database_deduplication(self):
        from news.feed_service import sync_batch_to_database

        initial_batch = get_hourly_cyber_news_batch(force_refresh=False)
        before_count = CyberThreatArticle.objects.count()
        sample_article = CyberThreatArticle.objects.first()
        original_slot = sample_article.hour_slot

        # Re-syncing the exact same articles under a newer hour_slot must NOT duplicate rows or overwrite hour_slot
        sync_batch_to_database(initial_batch["news"][:20], "2099-01-01-00", sources_checked=["UnitTest"])
        after_same_sync_count = CyberThreatArticle.objects.count()
        self.assertEqual(before_count, after_same_sync_count, "Articles must not duplicate on repeated batch sync")
        sample_article.refresh_from_db()
        self.assertEqual(sample_article.hour_slot, original_slot, "Existing articles must retain original hour_slot")

        # Repeated live/pool runs must also maintain strict source_url uniqueness
        get_hourly_cyber_news_batch(force_refresh=True)
        get_hourly_cyber_news_batch(force_refresh=True)
        total_rows = CyberThreatArticle.objects.count()
        distinct_urls = CyberThreatArticle.objects.values("source_url").distinct().count()
        self.assertEqual(total_rows, distinct_urls, "Every stored article must have a unique source_url")

    def test_ingestion_audit_logs(self):
        logs = ThreatIngestionLog.objects.all()
        self.assertGreaterEqual(logs.count(), 1)
        latest_log = logs.first()
        self.assertEqual(latest_log.status, "SUCCESS")
        self.assertGreater(latest_log.total_fetched, 0)

    def test_database_model_to_api_dict_contract(self):
        article = CyberThreatArticle.objects.first()
        self.assertIsNotNone(article)
        api_dict = article.to_api_dict()
        self.assertIn("id", api_dict)
        self.assertIn("title", api_dict)
        self.assertIn("severity", api_dict)
        self.assertIn("category", api_dict)
        self.assertIn("sourceUrl", api_dict)
        self.assertIn("osivaultDefense", api_dict)
        self.assertIn("moduleName", api_dict["osivaultDefense"])

    def test_monday_sunday_rollover_weekly_json_and_lock(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            news_dir = Path(tmpdir) / "weekly_news"
            sol_dir = Path(tmpdir) / "weekly_ai_solutions"
            with patch("news.weekly_archive.WEEKLY_NEWS_DIR", news_dir), patch(
                "news.weekly_archive.WEEKLY_SOLUTIONS_DIR", sol_dir
            ):
                sun = compute_week_info(date(2026, 11, 29))
                mon = compute_week_info(date(2026, 11, 30))
                self.assertEqual(sun["week_id"], "2026-W48")
                self.assertEqual(sun["start_date"], date(2026, 11, 23))
                self.assertEqual(sun["end_date"], date(2026, 11, 29))
                self.assertEqual(mon["week_id"], "2026-W49")
                self.assertEqual(mon["start_date"], date(2026, 11, 30))

                sun_hr1 = datetime(2026, 11, 29, 22, 30, 0, tzinfo=ZoneInfo("Asia/Kolkata"))
                sun_hr2 = datetime(2026, 11, 29, 23, 30, 0, tzinfo=ZoneInfo("Asia/Kolkata"))
                sample_items = [
                    {
                        "id": f"item-{i}",
                        "title": f"Critical Edge RCE Vector #{i}",
                        "category": "Zero-Day CVE",
                        "severity": "CRITICAL",
                        "cvssScore": 9.8,
                        "cve": f"CVE-2026-90{i:02d}",
                        "sourceName": "CISA KEV",
                        "sourceUrl": f"https://example.org/advisory/{i}",
                    }
                    for i in range(25)
                ]
                first_archive = append_hourly_news_to_weekly_json(sample_items, "2026-11-29-17", now_dt=sun_hr1)
                # Repeating the same articles on a second hour deduplicates URLs while tracking captures
                archive = append_hourly_news_to_weekly_json(sample_items, "2026-11-29-18", now_dt=sun_hr2)
                self.assertGreaterEqual(archive["unique_articles"], 25)
                self.assertEqual(archive["unique_articles"], first_archive["unique_articles"])
                self.assertEqual(archive["hourly_captures"], first_archive["hourly_captures"] + 25)
                loaded_archive = read_weekly_news_json("2026-W48")
                self.assertEqual(loaded_archive["totalUniqueArticles"], archive["unique_articles"])
                self.assertTrue((news_dir / "2026-W48" / "news_2026-W48.json").exists())

                # Monday 00:01 AM IST triggers W48 AI pipeline once and locks it
                mon_0001 = datetime(2026, 11, 30, 0, 1, 5, tzinfo=ZoneInfo("Asia/Kolkata"))
                run1 = run_monday_weekly_ai_pipeline(now_dt=mon_0001)
                self.assertEqual(run1["current_week_id"], "2026-W49")
                self.assertEqual(run1["previous_week_id"], "2026-W48")
                self.assertTrue(run1["triggered_now"])
                self.assertTrue(run1["previous_week_locked"])
                self.assertTrue((sol_dir / "2026-W48" / "solutions_2026-W48.json").exists())
                self.assertTrue((news_dir / "2026-W49" / "news_2026-W49.json").exists())

                w48_row = WeeklyThreatAnalysis.objects.get(week_id="2026-W48")
                self.assertTrue(w48_row.is_ai_processed)
                self.assertEqual(w48_row.top_threats.count(), 20)
                first_threat = w48_row.top_threats.first()
                self.assertTrue(first_threat.why_attack_happened)
                self.assertTrue(len(first_threat.prevention_strategies) >= 1)

                # Re-running Monday check must NOT reprocess already-locked W48
                run2 = run_monday_weekly_ai_pipeline(now_dt=mon_0001)
                self.assertFalse(run2["triggered_now"])
                self.assertTrue(run2["previous_week_locked"])

                client = APIClient()
                res = client.get("/api/news/weekly/")
                self.assertEqual(res.status_code, status.HTTP_200_OK)
                self.assertEqual(len(res.data["topThreats"]), 20)
                self.assertIn("whyAttackHappened", res.data["topThreats"][0])
                self.assertIn("preventionStrategies", res.data["topThreats"][0])
                self.assertIn("availableWeeks", res.data)


class CeleryTasksAndScheduleTestCase(TestCase):
    def test_celery_beat_schedules_and_tasks_registered(self):
        from osivault_server.celery import app as celery_app
        from news.tasks import (
            ensure_current_hour_quota_task,
            fetch_hourly_cyber_news_task,
            run_monday_weekly_ai_pipeline_task,
        )

        self.assertIsNotNone(celery_app)
        schedule = celery_app.conf.beat_schedule
        self.assertIn("osivault-hourly-cyber-news-fetch", schedule)
        self.assertIn("osivault-hourly-quota-watchdog", schedule)
        self.assertIn("osivault-monday-weekly-ai-solutions", schedule)
        self.assertIn("osivault-weekly-ai-catchup", schedule)

        self.assertIn("news.tasks.fetch_hourly_cyber_news_task", celery_app.tasks)
        self.assertIn("news.tasks.ensure_current_hour_quota_task", celery_app.tasks)
        self.assertIn("news.tasks.run_monday_weekly_ai_pipeline_task", celery_app.tasks)

        # Verify tasks execute cleanly in eager mode via .apply()
        fetch_res = fetch_hourly_cyber_news_task.apply(kwargs={"force_refresh": True}).get()
        self.assertEqual(fetch_res["status"], "ok")
        self.assertGreaterEqual(fetch_res["newThisHourCount"], 20)

        quota_res = ensure_current_hour_quota_task.apply().get()
        self.assertEqual(quota_res["status"], "SATISFIED")

        weekly_res = run_monday_weekly_ai_pipeline_task.apply().get()
        self.assertIn("current_week_id", weekly_res)
