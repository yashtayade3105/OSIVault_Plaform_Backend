from django.contrib import admin
from news.models import CyberThreatArticle, ThreatIngestionLog


@admin.register(CyberThreatArticle)
class CyberThreatArticleAdmin(admin.ModelAdmin):
    list_display = ("slug_id", "title", "category", "severity", "source", "published_at", "is_live_feed")
    list_filter = ("severity", "category", "is_live_feed", "source", "hour_slot")
    search_fields = ("title", "summary", "cve", "source", "attack_vector")
    readonly_fields = ("id", "ingested_at", "updated_at")
    ordering = ("-published_at",)


@admin.register(ThreatIngestionLog)
class ThreatIngestionLogAdmin(admin.ModelAdmin):
    list_display = ("cycle_id", "hour_slot", "status", "total_fetched", "new_articles_saved", "duration_ms", "timestamp")
    list_filter = ("status", "hour_slot")
    readonly_fields = ("id", "timestamp")
    ordering = ("-timestamp",)
