import hmac
import os
from django.db.models import Q
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from .feed_service import get_hourly_cyber_news_batch
from .weekly_service import (
    generate_weekly_analysis_report,
    get_weekly_pipeline_status,
)
from .ai_engine import (
    get_active_ai_provider,
    get_configured_gemini_model,
    persist_env_setting,
    query_gemini_free_api,
    query_groq_free_api,
)
from .scheduler import get_daemon_stats
from .models import CyberThreatArticle, ThreatIngestionLog, WeeklyThreatAnalysis


def _is_admin_authorized(request) -> bool:
    """Enforces X-OSIVault-Admin-Token when OSIVAULT_ADMIN_TOKEN is configured in production."""
    expected = os.environ.get("OSIVAULT_ADMIN_TOKEN", "").strip()
    if not expected:
        return True
    provided = str(request.headers.get("X-OSIVault-Admin-Token", "")).strip()
    return bool(provided) and hmac.compare_digest(provided, expected)


class NewsFeedAPIView(APIView):
    """
    GET /api/news
    GET /api/news/
    Returns real-time hourly cyber security news batch with full MITRE ATT&CK
    and OSIVault defense blueprint correlation.
    Supports ?all=true to browse all persisted historical articles from the database.
    """
    def get(self, request, *args, **kwargs):
        category = request.query_params.get("category")
        severity = request.query_params.get("severity")
        search = request.query_params.get("search")
        force_refresh = request.query_params.get("forceRefresh", "").lower() == "true"
        include_all = request.query_params.get("all", "").lower() == "true"

        data = get_hourly_cyber_news_batch(
            force_refresh=force_refresh,
            category_filter=category,
            severity_filter=severity,
            search_query=search,
        )

        # If user explicitly requests full extended archive up to 2,500 articles
        if include_all:
            try:
                active_slot = data.get("automation", {}).get("latestHourSlot")
                qs = CyberThreatArticle.objects.all().order_by(
                    "-hour_slot", "-is_live_feed", "-published_at", "-ingested_at", "batch_index"
                )
                if category and category.lower() != "all":
                    qs = qs.filter(category__iexact=category)
                if severity and severity.lower() != "all":
                    qs = qs.filter(severity__iexact=severity)
                if search:
                    q = search.strip()
                    qs = qs.filter(
                        Q(title__icontains=q)
                        | Q(summary__icontains=q)
                        | Q(cve__icontains=q)
                        | Q(source__icontains=q)
                    )

                all_items = [a.to_api_dict(active_hour_slot=active_slot) for a in qs[:2500]]
                data["news"] = all_items
                data["counts"]["totalInBatch"] = len(all_items)
                data["counts"]["filteredCount"] = len(all_items)
                data["counts"]["newThisHourCount"] = sum(1 for n in all_items if n.get("isNewThisHour"))
                data["counts"]["criticalCount"] = sum(1 for n in all_items if n.get("severity") == "CRITICAL")
                data["counts"]["highCount"] = sum(1 for n in all_items if n.get("severity") == "HIGH")
                data["counts"]["liveFeedCount"] = sum(1 for n in all_items if n.get("isLiveFeed"))
            except Exception:
                pass

        response = Response(data, status=status.HTTP_200_OK)
        response["Cache-Control"] = "no-store, max-age=0"
        response["X-OSIVault-Engine"] = "Django-REST-Framework-v3.15"
        return response


class WeeklyAnalysisAPIView(APIView):
    """
    GET /api/news/weekly/
    GET /api/news/weekly/<week_id>/
    Returns AI-synthesized Weekly Cyber Threat Intelligence report,
    including the Top 20 ranked threats and verified OSIVault cryptographic solutions.
    """
    def get(self, request, week_id=None, *args, **kwargs):
        try:
            if week_id:
                analysis = generate_weekly_analysis_report(week_id=week_id)
            else:
                latest_processed = (
                    WeeklyThreatAnalysis.objects.filter(is_ai_processed=True)
                    .order_by("-start_date", "-processed_at", "-created_at")
                    .first()
                )
                analysis = (
                    latest_processed
                    if (latest_processed and latest_processed.top_threats.count() >= 20)
                    else generate_weekly_analysis_report()
                )

            # Email-inbox ordering: newest processed week appears at the very top, preserving all prior weeks
            all_rows = WeeklyThreatAnalysis.objects.all().order_by("-start_date", "-processed_at", "-created_at")
            available_weeks = [
                {
                    "week_id": w.week_id,
                    "week_title": w.week_title,
                    "date_slot_label": w.date_slot_label or f"{w.start_date.strftime('%a %b %d')} - {w.end_date.strftime('%a %b %d, %Y')}",
                    "start_date": w.start_date.isoformat(),
                    "end_date": w.end_date.isoformat(),
                    "input_articles_given_to_ai": w.input_articles_given_to_ai or w.total_threats_analyzed,
                    "hourly_captures_count": w.hourly_captures_count,
                    "total_threats_analyzed": w.total_threats_analyzed,
                    "critical_count": w.critical_count,
                    "is_ai_processed": w.is_ai_processed,
                    "processed_at": w.processed_at.isoformat() if w.processed_at else None,
                    "ai_model_name": w.ai_model_name,
                    "executive_summary_preview": (w.executive_summary or "")[:220],
                }
                for w in all_rows
            ]

            data = analysis.to_api_dict()
            data["availableWeeks"] = available_weeks
            data["pipelineStatus"] = get_weekly_pipeline_status()
            data["activeAI"] = get_active_ai_provider()

            return Response(data, status=status.HTTP_200_OK)
        except Exception as e:
            return Response(
                {"status": "error", "message": f"Weekly analysis synthesis failed: {str(e)}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


class WeeklyAnalysisGenerateAPIView(APIView):
    """
    POST /api/news/weekly/generate/
    Forces an immediate re-synthesis of the weekly threat analysis and OSIVault blueprints.
    """
    def post(self, request, *args, **kwargs):
        if not _is_admin_authorized(request):
            return Response(
                {"status": "error", "message": "Forbidden: Valid X-OSIVault-Admin-Token required in production."},
                status=status.HTTP_403_FORBIDDEN,
            )
        week_id = request.data.get("week_id")
        try:
            analysis = generate_weekly_analysis_report(week_id=week_id, force_regenerate=True)
            return Response(
                {
                    "status": "success",
                    "message": f"Successfully regenerated weekly analysis for {analysis.week_id}",
                    "analysis": analysis.to_api_dict(),
                    "activeAI": get_active_ai_provider(),
                },
                status=status.HTTP_200_OK,
            )
        except Exception as e:
            return Response(
                {"status": "error", "message": str(e)},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


class AIStatusAPIView(APIView):
    """
    GET /api/news/ai-status/
    Returns active Free AI provider configuration and quota details.
    """
    def get(self, request, *args, **kwargs):
        provider_info = get_active_ai_provider()
        gemini_model = get_configured_gemini_model()
        return Response(
            {
                "status": "success",
                "activeAI": provider_info,
                "supportedFreeProviders": [
                    {
                        "id": "gemini",
                        "name": f"Google Gemini ({gemini_model})",
                        "freeQuota": "15 RPM • Configured Gemini API Model",
                        "instructions": "Get API key at https://aistudio.google.com/app/apikey",
                        "getKeyUrl": "https://aistudio.google.com/app/apikey",
                        "isConfigured": bool(os.environ.get("GEMINI_API_KEY")),
                    },
                    {
                        "id": "groq",
                        "name": "Groq Cloud (Llama 3.3 70B Versatile)",
                        "freeQuota": "30 RPM • Ultra-Fast 500+ tok/s • 100% Free",
                        "instructions": "Get free API key at https://console.groq.com",
                        "getKeyUrl": "https://console.groq.com/keys",
                        "isConfigured": bool(os.environ.get("GROQ_API_KEY")),
                    },
                    {
                        "id": "ollama",
                        "name": "Local Ollama (Offline AI)",
                        "freeQuota": "Unlimited • Runs on your machine • Zero Cloud",
                        "instructions": "Run 'ollama run qwen2.5-coder' or 'ollama run llama3.1'",
                        "getKeyUrl": "https://ollama.ai",
                        "isConfigured": provider_info.get("provider") == "ollama",
                    },
                ],
            },
            status=status.HTTP_200_OK,
        )


class AIConfigureAPIView(APIView):
    """
    POST /api/news/ai-configure/
    Sets free AI API key dynamically and verifies connection.
    """
    def post(self, request, *args, **kwargs):
        if not _is_admin_authorized(request):
            return Response(
                {"status": "error", "message": "Forbidden: Valid X-OSIVault-Admin-Token required in production."},
                status=status.HTTP_403_FORBIDDEN,
            )
        provider = request.data.get("provider", "gemini").lower()
        api_key = request.data.get("api_key", "").strip()

        if not api_key:
            return Response(
                {"status": "error", "message": "API key cannot be empty."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if provider == "gemini":
            model_name = request.data.get("model", "").strip() or get_configured_gemini_model()
            test_resp = query_gemini_free_api('{"status": "ok", "message": "OSIVault AI Connected"}', api_key, model_name=model_name)
            if test_resp:
                persist_env_setting("GEMINI_API_KEY", api_key)
                persist_env_setting("GEMINI_MODEL", model_name)
                return Response(
                    {
                        "status": "success",
                        "message": f"Google Gemini ({model_name}) connected & saved permanently!",
                        "activeAI": get_active_ai_provider(),
                    },
                    status=status.HTTP_200_OK,
                )
            return Response(
                {"status": "error", "message": f"Failed to validate Gemini API Key with model '{model_name}'."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        elif provider == "groq":
            test_resp = query_groq_free_api('{"status": "ok"}', api_key)
            if test_resp:
                persist_env_setting("GROQ_API_KEY", api_key)
                return Response(
                    {
                        "status": "success",
                        "message": "Groq Llama 3.3 Free AI connected & saved permanently!",
                        "activeAI": get_active_ai_provider(),
                    },
                    status=status.HTTP_200_OK,
                )
            return Response(
                {"status": "error", "message": "Failed to validate Groq API Key. Please verify key from Groq Console."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        else:
            return Response(
                {"status": "error", "message": "Unsupported provider. Choose 'gemini' or 'groq'."},
                status=status.HTTP_400_BAD_REQUEST,
            )


class NewsDaemonStatusAPIView(APIView):
    """
    GET /api/news/daemon-status/
    Returns real-time background scheduler daemon stats, article count, and ingestion logs.
    """
    def get(self, request, *args, **kwargs):
        stats = get_daemon_stats()
        total_articles = CyberThreatArticle.objects.count()
        total_logs = ThreatIngestionLog.objects.count()
        total_weekly = WeeklyThreatAnalysis.objects.count()
        recent_logs = list(
            ThreatIngestionLog.objects.all().order_by("-timestamp")[:5].values(
                "cycle_id", "hour_slot", "new_articles_saved", "existing_articles_updated", "status", "timestamp"
            )
        )
        celery_only = os.environ.get("OSIVAULT_USE_CELERY_ONLY", "False").lower() in ("true", "1", "yes")
        broker_url = (
            os.environ.get("CELERY_BROKER_URL", "").strip()
            or os.environ.get("REDIS_URL", "").strip()
        )
        return Response(
            {
                "status": "online",
                "daemon": stats,
                "celery": {
                    "brokerConfigured": bool(broker_url),
                    "celeryOnlyMode": celery_only,
                    "schedules": [
                        "osivault-hourly-cyber-news-fetch",
                        "osivault-hourly-quota-watchdog",
                        "osivault-monday-weekly-ai-solutions",
                        "osivault-weekly-ai-catchup",
                    ],
                },
                "weeklyPipeline": get_weekly_pipeline_status(),
                "database": {
                    "totalArticlesStored": total_articles,
                    "totalIngestionCycles": total_logs,
                    "totalWeeklyReports": total_weekly,
                    "recentCycles": recent_logs,
                },
            },
            status=status.HTTP_200_OK,
        )
