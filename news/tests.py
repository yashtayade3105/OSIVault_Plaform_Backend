import os
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

from django.test import TestCase
from rest_framework import status
from rest_framework.test import APIClient

from news.feed_service import (
    clean_html,
    clean_url,
    enrich_feed_item,
    format_relative_time,
    get_hourly_cyber_news_batch,
    sync_batch_to_database,
)
from news.models import CyberThreatArticle, ThreatIngestionLog, WeeklyThreatAnalysis, WeeklyTopThreat
from news.scheduler import _compute_quarter_slot, _was_recently_synced, get_daemon_stats
from news.serializers import CyberThreatArticleSerializer
from news.weekly_archive import append_hourly_news_to_weekly_json, read_weekly_news_json
from news.weekly_service import (
    _build_weekly_candidates_and_summary,
    _serialize_db_article_for_pool,
    compute_week_info,
    generate_weekly_analysis_report,
    run_monday_weekly_ai_pipeline,
)


class NewsFeedServiceTestCase(TestCase):
    def test_url_and_html_cleaning(self):
        dirty_url = "<![CDATA[https://www.darkreading.com/attack-report]]>"
        self.assertEqual(clean_url(dirty_url), "https://www.darkreading.com/attack-report")

        dirty_html = '<p>Critical breach at &quot;Acme Corp&quot;<![CDATA[ leaked 50k SSNs ]]></p>'
        cleaned = clean_html(dirty_html)
        self.assertIn('Critical breach at "Acme Corp"', cleaned)
        self.assertNotIn("<![CDATA[", cleaned)

    def test_enrich_feed_item_classification_and_cve(self):
        item = enrich_feed_item(
            title="Critical Ransomware LockBit CVE-2026-44112 actively exploited",
            summary="Mass exploitation from 198.51.100.42 hash " + ("a" * 64),
            url="<![CDATA[https://cisa.gov/kev/cve-2026-44112]]>",
            source="CISA KEV",
            pub_date_str="2026-12-01T10:00:00Z",
        )
        self.assertEqual(item["category"], "Ransomware")
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertEqual(item["cve"], "CVE-2026-44112")
        self.assertEqual(item["osivaultDefense"]["moduleSlug"], "audit")
        self.assertIn("198.51.100.42", item["iocs"]["ips"])
        self.assertIn("a" * 64, item["iocs"]["hashes"])
        self.assertEqual(item["reliabilityScore"], 100.0)

    def test_enrich_identity_and_supply_chain_categories(self):
        auth_item = enrich_feed_item(
            title="OAuth token session hijacking credential stuffing",
            summary="Compromised JWT replay bypasses legacy MFA",
            url="https://example.com/auth-issue",
            source="THN",
        )
        self.assertEqual(auth_item["category"], "Identity & Auth")
        self.assertEqual(auth_item["osivaultDefense"]["moduleSlug"], "auth")

        sc_item = enrich_feed_item(
            title="Malicious PyPI npm supply chain dependency backdoor",
            summary="Compromised open source package builds",
            url="https://example.com/sc-issue",
            source="Bleeping",
        )
        self.assertEqual(sc_item["category"], "Supply Chain")
        self.assertEqual(sc_item["osivaultDefense"]["moduleSlug"], "sign")

    def test_format_relative_time_variants(self):
        now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(format_relative_time(now - timedelta(seconds=20), now), "Just now")
        self.assertEqual(format_relative_time(now - timedelta(minutes=1), now), "1 min ago")
        self.assertEqual(format_relative_time(now - timedelta(minutes=15), now), "15 mins ago")
        self.assertEqual(format_relative_time(now - timedelta(hours=1), now), "1 hour ago")
        self.assertEqual(format_relative_time(now - timedelta(hours=5), now), "5 hours ago")
        self.assertEqual(format_relative_time(now - timedelta(days=1), now), "Yesterday")
        self.assertEqual(format_relative_time(now - timedelta(days=3), now), "3 days ago")

    def test_news_feed_batch_generation(self):
        feed_data = get_hourly_cyber_news_batch(force_refresh=True)
        self.assertIn("news", feed_data)
        self.assertIn("counts", feed_data)
        self.assertIn("automation", feed_data)
        self.assertGreaterEqual(len(feed_data["news"]), 20)
        self.assertEqual(feed_data["automation"]["cronStatus"], "ACTIVE")

    def test_news_api_endpoint_headers_and_filters(self):
        get_hourly_cyber_news_batch(force_refresh=True)
        client = APIClient()
        response = client.get("/api/news/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["status"], "success")
        self.assertGreaterEqual(len(response.data["news"]), 20)
        self.assertEqual(response["Cache-Control"], "no-store, max-age=0")

        sev_res = client.get("/api/news/?severity=CRITICAL")
        self.assertEqual(sev_res.status_code, status.HTTP_200_OK)
        for item in sev_res.data["news"]:
            self.assertEqual(item["severity"], "CRITICAL")

        cat_res = client.get("/api/news/?category=Ransomware")
        self.assertEqual(cat_res.status_code, status.HTTP_200_OK)
        for item in cat_res.data["news"]:
            self.assertEqual(item["category"], "Ransomware")

        all_res = client.get("/api/news/?all=true")
        self.assertEqual(all_res.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(all_res.data["counts"]["totalInBatch"], 20)

    def test_news_daemon_status_and_ai_endpoints(self):
        get_hourly_cyber_news_batch(force_refresh=True)
        client = APIClient()
        res_daemon = client.get("/api/news/daemon-status/")
        self.assertEqual(res_daemon.status_code, status.HTTP_200_OK)
        self.assertEqual(res_daemon.data["status"], "online")
        self.assertIn("weeklyPipeline", res_daemon.data)
        self.assertGreaterEqual(res_daemon.data["database"]["totalArticlesStored"], 20)

        res_ai = client.get("/api/news/ai-status/")
        self.assertEqual(res_ai.status_code, status.HTTP_200_OK)
        self.assertEqual(len(res_ai.data["supportedFreeProviders"]), 3)

    def test_admin_token_guards_on_ai_and_weekly_generate(self):
        client = APIClient()
        with patch.dict(os.environ, {"OSIVAULT_ADMIN_TOKEN": "super-secret-admin-999"}):
            res_forbid1 = client.post("/api/news/ai-configure/", {"provider": "gemini", "api_key": "abc"}, format="json")
            self.assertEqual(res_forbid1.status_code, status.HTTP_403_FORBIDDEN)

            res_forbid2 = client.post("/api/news/weekly/generate/", {}, format="json")
            self.assertEqual(res_forbid2.status_code, status.HTTP_403_FORBIDDEN)

            res_bad_key = client.post(
                "/api/news/ai-configure/",
                {"provider": "gemini", "api_key": ""},
                format="json",
                HTTP_X_OSIVAULT_ADMIN_TOKEN="super-secret-admin-999",
            )
            self.assertEqual(res_bad_key.status_code, status.HTTP_400_BAD_REQUEST)

            res_bad_prov = client.post(
                "/api/news/ai-configure/",
                {"provider": "unknown", "api_key": "testkey"},
                format="json",
                HTTP_X_OSIVAULT_ADMIN_TOKEN="super-secret-admin-999",
            )
            self.assertEqual(res_bad_prov.status_code, status.HTTP_400_BAD_REQUEST)


class CyberThreatDatabasePersistenceTestCase(TestCase):
    def setUp(self):
        get_hourly_cyber_news_batch(force_refresh=True)

    def test_articles_and_logs_persisted(self):
        self.assertGreaterEqual(CyberThreatArticle.objects.count(), 20)
        latest_log = ThreatIngestionLog.objects.first()
        self.assertIsNotNone(latest_log)
        self.assertEqual(latest_log.status, "SUCCESS")
        self.assertGreater(latest_log.total_fetched, 0)

    def test_database_deduplication_and_hour_slot_retention(self):
        initial_batch = get_hourly_cyber_news_batch(force_refresh=False)
        before_count = CyberThreatArticle.objects.count()
        sample_article = CyberThreatArticle.objects.first()
        original_slot = sample_article.hour_slot

        sync_batch_to_database(initial_batch["news"][:20], "2099-01-01-00", sources_checked=["UnitTest"])
        self.assertEqual(CyberThreatArticle.objects.count(), before_count)
        sample_article.refresh_from_db()
        self.assertEqual(sample_article.hour_slot, original_slot)

        total_rows = CyberThreatArticle.objects.count()
        distinct_urls = CyberThreatArticle.objects.values("source_url").distinct().count()
        self.assertEqual(total_rows, distinct_urls)

    def test_serializer_and_to_api_dict_contract(self):
        article = CyberThreatArticle.objects.first()
        api_dict = article.to_api_dict(active_hour_slot=article.hour_slot)
        self.assertTrue(api_dict["isNewThisHour"])
        self.assertIn("osivaultDefense", api_dict)

        ser_data = CyberThreatArticleSerializer(article).data
        self.assertEqual(ser_data["id"], article.slug_id)
        self.assertEqual(ser_data["sourceUrl"], article.source_url)

    def test_serialize_db_article_for_pool_regression(self):
        article = CyberThreatArticle.objects.first()
        pool_item = _serialize_db_article_for_pool(article)
        self.assertEqual(pool_item["external_id"], article.slug_id)
        self.assertEqual(pool_item["source"], article.source)
        self.assertEqual(pool_item["sourceUrl"], article.source_url)

    def test_weekly_db_supplement_and_long_source_url(self):
        long_url = "https://advisory.example.org/" + ("x" * 700)
        art = CyberThreatArticle.objects.first()
        art.source_url = long_url
        art.save(update_fields=["source_url"])

        with tempfile.TemporaryDirectory() as tmpdir:
            news_dir = Path(tmpdir) / "weekly_news"
            sol_dir = Path(tmpdir) / "weekly_ai_solutions"
            with patch("news.weekly_archive.WEEKLY_NEWS_DIR", news_dir), patch(
                "news.weekly_archive.WEEKLY_SOLUTIONS_DIR", sol_dir
            ):
                analysis = generate_weekly_analysis_report(week_id="2026-W49", force_regenerate=True)
                self.assertEqual(analysis.top_threats.count(), 20)
                matching = WeeklyTopThreat.objects.filter(source_article_url=long_url).first()
                self.assertIsNotNone(matching)
                self.assertGreater(len(matching.source_article_url), 500)

    def test_scheduler_helpers_and_coordination(self):
        dt = datetime(2026, 12, 6, 14, 32, tzinfo=timezone.utc)
        self.assertEqual(_compute_quarter_slot(dt), "2026-12-06-14-q2")
        self.assertIsInstance(get_daemon_stats(), dict)
        sample_slot = CyberThreatArticle.objects.first().hour_slot
        self.assertIsInstance(_was_recently_synced(min_interval_seconds=60, target_hour_slot=sample_slot), bool)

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
                self.assertEqual(mon["week_id"], "2026-W49")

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
                        "source": "CISA KEV",
                        "sourceUrl": f"https://example.org/advisory/{i}",
                    }
                    for i in range(25)
                ]
                first_archive = append_hourly_news_to_weekly_json(sample_items, "2026-11-29-17", now_dt=sun_hr1)
                archive = append_hourly_news_to_weekly_json(sample_items, "2026-11-29-18", now_dt=sun_hr2)
                self.assertEqual(archive["unique_articles"], first_archive["unique_articles"])
                self.assertEqual(archive["hourly_captures"], first_archive["hourly_captures"] + 25)
                loaded_archive = read_weekly_news_json("2026-W48")
                self.assertEqual(loaded_archive["totalUniqueArticles"], archive["unique_articles"])

                mon_0001 = datetime(2026, 11, 30, 0, 1, 5, tzinfo=ZoneInfo("Asia/Kolkata"))
                run1 = run_monday_weekly_ai_pipeline(now_dt=mon_0001)
                self.assertTrue(run1["triggered_now"])
                self.assertTrue(run1["previous_week_locked"])
                self.assertTrue((sol_dir / "2026-W48" / "solutions_2026-W48.json").exists())

                w48_row = WeeklyThreatAnalysis.objects.get(week_id="2026-W48")
                self.assertTrue(w48_row.is_ai_processed)
                self.assertEqual(w48_row.top_threats.count(), 20)

                run2 = run_monday_weekly_ai_pipeline(now_dt=mon_0001)
                self.assertFalse(run2["triggered_now"])

                client = APIClient()
                res = client.get("/api/news/weekly/")
                self.assertEqual(res.status_code, status.HTTP_200_OK)
                self.assertEqual(len(res.data["topThreats"]), 20)
                self.assertIn("availableWeeks", res.data)

                detail = client.get("/api/news/weekly/2026-W48/")
                self.assertEqual(detail.status_code, status.HTTP_200_OK)
                self.assertEqual(detail.data["weekId"], "2026-W48")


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

        fetch_res = fetch_hourly_cyber_news_task.apply(kwargs={"force_refresh": True}).get()
        self.assertEqual(fetch_res["status"], "ok")
        self.assertGreaterEqual(fetch_res["newThisHourCount"], 20)

        quota_res = ensure_current_hour_quota_task.apply().get()
        self.assertEqual(quota_res["status"], "SATISFIED")

        weekly_res = run_monday_weekly_ai_pipeline_task.apply().get()
        self.assertIn("current_week_id", weekly_res)


class NewsModelsAndAIEngineUnitTestCase(TestCase):
    def test_cloud_security_and_crypto_classification(self):
        cloud = enrich_feed_item(
            title="Misconfigured AWS S3 Kubernetes container bucket policy",
            summary="Cloud infrastructure IAM privilege bypass",
            url="https://example.com/cloud-1",
            source="Bleeping",
        )
        self.assertEqual(cloud["category"], "Cloud Security")
        self.assertEqual(cloud["osivaultDefense"]["moduleSlug"], "watch")

        crypto = enrich_feed_item(
            title="Weak RSA TLS cipher downgrade breaks HMAC verification",
            summary="Cryptographic oracle vulnerability",
            url="https://example.com/crypto-1",
            source="DarkReading",
        )
        self.assertEqual(crypto["category"], "Cryptographic Failure")
        self.assertEqual(crypto["osivaultDefense"]["moduleSlug"], "fields")

    def test_default_zero_day_classification_and_no_fake_iocs(self):
        zd = enrich_feed_item(
            title="New Apache HTTP Server vulnerability CVE-2026-12345",
            summary="Remote command execution flaw without IoCs",
            url="https://example.com/zd-1",
            source="NVD",
        )
        self.assertEqual(zd["category"], "Zero-Day CVE")
        self.assertEqual(zd["iocs"]["ips"], [])
        self.assertEqual(zd["iocs"]["hashes"], [])
        self.assertEqual(zd["iocs"]["domains"], ["example.com"])

    def test_ai_engine_json_strip_and_parse_safe(self):
        from news.ai_engine import _parse_json_safe, _strip_json_fences, get_active_ai_provider

        fenced = '```json\n{"status": "ok", "count": 2}\n```'
        self.assertEqual(_strip_json_fences(fenced), '{"status": "ok", "count": 2}')
        self.assertEqual(_parse_json_safe(fenced), {"status": "ok", "count": 2})
        self.assertIsNone(_parse_json_safe("not-valid-json"))
        self.assertIsNone(_parse_json_safe("[1, 2, 3]"))  # dict required

        provider = get_active_ai_provider()
        self.assertTrue(provider["isFree"])
        self.assertIn("provider", provider)

    def test_weekly_timezone_and_week_id_boundaries(self):
        from news.weekly_archive import get_week_timezone, to_week_local_dt
        from news.weekly_service import _parse_week_id_info

        with patch.dict(os.environ, {"NEWS_WEEK_TIMEZONE": "Invalid/Timezone_Name"}):
            self.assertEqual(str(get_week_timezone()), "UTC")

        with patch.dict(os.environ, {"NEWS_WEEK_TIMEZONE": "Asia/Kolkata"}):
            self.assertEqual(str(get_week_timezone()), "Asia/Kolkata")
            naive_dt = datetime(2026, 12, 6, 12, 0, 0)
            local_dt = to_week_local_dt(naive_dt)
            self.assertEqual(local_dt.hour, 17)
            self.assertEqual(local_dt.minute, 30)

        w49 = _parse_week_id_info("2026-W49")
        self.assertEqual(w49["start_date"], date(2026, 11, 30))
        self.assertEqual(w49["end_date"], date(2026, 12, 6))

    def test_weekly_top_threat_unique_rank_constraint(self):
        from django.db import IntegrityError

        analysis = WeeklyThreatAnalysis.objects.create(
            week_id="2026-W40",
            start_date=date(2026, 9, 28),
            end_date=date(2026, 10, 4),
            executive_summary="Test summary",
        )
        WeeklyTopThreat.objects.create(
            weekly_analysis=analysis,
            rank=1,
            title="Threat #1",
            category="Zero-Day CVE",
            severity="CRITICAL",
            detected_date=datetime(2026, 10, 1, tzinfo=timezone.utc),
            attack_vector="RCE",
            danger_factor_analysis="High risk",
            market_gap_analysis="No WAF rule",
        )
        with self.assertRaises(IntegrityError):
            WeeklyTopThreat.objects.create(
                weekly_analysis=analysis,
                rank=1,
                title="Duplicate Rank Threat",
                category="Zero-Day CVE",
                severity="CRITICAL",
                detected_date=datetime(2026, 10, 1, tzinfo=timezone.utc),
                attack_vector="RCE",
                danger_factor_analysis="High risk",
                market_gap_analysis="No WAF rule",
            )

    def test_feed_sources_catalog_integrity_and_valid_urls(self):
        from news.feed_sources import CORE_CYBER_SOURCES, CYBER_NEWS_SOURCES, EXTENDED_CYBER_SOURCES

        self.assertGreaterEqual(len(CYBER_NEWS_SOURCES), 200)
        self.assertGreaterEqual(len(CORE_CYBER_SOURCES), 5)
        self.assertGreaterEqual(len(EXTENDED_CYBER_SOURCES), 150)
        allowed_kinds = {"rss", "cisa_kev", "circl_cve", "nvd_cve", "ransomware_live", "threatfox"}
        for name, url, label, kind in CORE_CYBER_SOURCES:
            self.assertTrue(url.startswith("https://"))
            self.assertIn(kind, allowed_kinds)
            self.assertTrue(name and label)

    def test_threat_and_weekly_catalogs_valid_schema(self):
        from news.threat_catalog import VERIFIED_CYBER_INTELLIGENCE_POOL
        from news.weekly_catalog import TOP_WEEKLY_THREAT_CATALOG

        self.assertGreaterEqual(len(VERIFIED_CYBER_INTELLIGENCE_POOL), 20)
        for item in VERIFIED_CYBER_INTELLIGENCE_POOL:
            self.assertIn("title", item)
            self.assertIn("sourceUrl", item)
            self.assertIn("osivaultDefense", item)

        self.assertGreaterEqual(len(TOP_WEEKLY_THREAT_CATALOG), 20)
        for item in TOP_WEEKLY_THREAT_CATALOG:
            self.assertIn("solution", item)
            self.assertIn("target_module", item["solution"])

    def test_sync_batch_handles_empty_and_missing_source_url(self):
        self.assertFalse(sync_batch_to_database([], "2026-12-06-10"))
        sync_batch_to_database(
            [{"title": "No URL Advisory", "summary": "Test", "severity": "HIGH", "category": "Zero-Day CVE"}],
            "2026-12-06-10",
            sources_checked=["UnitTest"],
        )
        art = CyberThreatArticle.objects.filter(title="No URL Advisory").first()
        self.assertIsNotNone(art)
        self.assertTrue(art.source_url.startswith("https://threat-intel.internal/"))

    def test_clean_url_strips_quotes_and_preserves_query_string(self):
        raw = '  "https://nvd.nist.gov/vuln/detail/CVE-2026-1111?ref=feed"  '
        self.assertEqual(clean_url(raw), "https://nvd.nist.gov/vuln/detail/CVE-2026-1111?ref=feed")

    def test_cross_week_deduplication_excludes_prior_solved_urls(self):
        prior = WeeklyThreatAnalysis.objects.create(
            week_id="2026-W47",
            start_date=date(2026, 11, 16),
            end_date=date(2026, 11, 22),
            executive_summary="Prior summary",
            is_ai_processed=True,
        )
        WeeklyTopThreat.objects.create(
            weekly_analysis=prior,
            rank=1,
            title="Already Solved Attack",
            category="Zero-Day CVE",
            severity="CRITICAL",
            detected_date=datetime(2026, 11, 18, tzinfo=timezone.utc),
            source_article_url="https://example.com/already-solved/",
            attack_vector="RCE",
            danger_factor_analysis="Old",
            market_gap_analysis="Old",
        )
        from news.weekly_service import _get_previously_processed_urls

        excluded = _get_previously_processed_urls("2026-W49")
        self.assertIn("example.com/already-solved", excluded)


