from rest_framework import serializers
from news.models import CyberThreatArticle, ThreatIngestionLog


class CyberThreatArticleSerializer(serializers.ModelSerializer):
    """
    DRF Serializer formatting CyberThreatArticle to the frontend JSON specification.
    """
    batchIndex = serializers.IntegerField(source="batch_index")
    hourWindow = serializers.CharField(source="hour_window")
    fullAnalysis = serializers.CharField(source="full_analysis")
    reliabilityScore = serializers.FloatField(source="reliability_score")
    sourceUrl = serializers.CharField(source="source_url")
    sourceType = serializers.CharField(source="source_type")
    timestamp = serializers.SerializerMethodField()
    relativeTime = serializers.CharField(source="relative_time", read_only=True)
    affectedEntities = serializers.JSONField(source="affected_entities")
    cvssScore = serializers.FloatField(source="cvss_score", allow_null=True)
    mitreTactic = serializers.CharField(source="mitre_tactic", allow_null=True)
    mitreId = serializers.CharField(source="mitre_id", allow_null=True)
    attackVector = serializers.CharField(source="attack_vector", allow_null=True)
    isLiveFeed = serializers.BooleanField(source="is_live_feed")
    osivaultDefense = serializers.JSONField(source="osivault_defense")

    class Meta:
        model = CyberThreatArticle
        fields = [
            "id",
            "slug_id",
            "batchIndex",
            "hourWindow",
            "title",
            "summary",
            "fullAnalysis",
            "category",
            "severity",
            "reliabilityScore",
            "source",
            "sourceUrl",
            "sourceType",
            "timestamp",
            "relativeTime",
            "affectedEntities",
            "cve",
            "cvssScore",
            "mitreTactic",
            "mitreId",
            "attackVector",
            "isLiveFeed",
            "iocs",
            "osivaultDefense",
        ]

    def get_timestamp(self, obj):
        return obj.published_at.isoformat() if obj.published_at else ""

    def to_representation(self, instance):
        repr_data = super().to_representation(instance)
        # Use slug_id as the primary public id if available
        if instance.slug_id:
            repr_data["id"] = instance.slug_id
        return repr_data


class ThreatIngestionLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatIngestionLog
        fields = "__all__"
