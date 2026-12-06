import uuid
from django.db import models
from django.utils import timezone


class CyberThreatArticle(models.Model):
    """
    Enterprise Threat Intelligence Article Model.
    Provides immutable/persisted cyber threat records, deduplication via source_url,
    and fast indexed search across CVE, MITRE ATT&CK, severity, and categories.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    slug_id = models.CharField(max_length=64, unique=True, db_index=True, help_text="External client ID (e.g. cyn-2026-11-20-10-01)")
    batch_index = models.PositiveIntegerField(default=1)
    hour_window = models.CharField(max_length=64, default="09:00 - 10:00 IST / UTC")
    hour_slot = models.CharField(max_length=32, db_index=True, help_text="Grouping slot (e.g. 2026-11-20-10)")

    week_identifier = models.CharField(max_length=16, db_index=True, blank=True, default="")
    iso_year = models.PositiveIntegerField(default=2026, db_index=True)
    iso_week = models.PositiveIntegerField(default=47, db_index=True)
    novelty_status = models.CharField(max_length=64, default="STANDARD_EXPLOIT", db_index=True)

    title = models.CharField(max_length=512)
    summary = models.TextField()
    full_analysis = models.TextField()

    category = models.CharField(max_length=64, db_index=True)
    severity = models.CharField(max_length=32, db_index=True)
    reliability_score = models.FloatField(default=99.5)

    source = models.CharField(max_length=128, db_index=True)
    source_url = models.URLField(max_length=1024, unique=True, db_index=True)
    source_type = models.CharField(max_length=64, default="LIVE_INTERNET_FEED", db_index=True)

    published_at = models.DateTimeField(db_index=True)
    ingested_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    is_live_feed = models.BooleanField(default=False, db_index=True)
    cve = models.CharField(max_length=64, null=True, blank=True, db_index=True)
    cvss_score = models.FloatField(null=True, blank=True)
    mitre_tactic = models.CharField(max_length=128, null=True, blank=True)
    mitre_id = models.CharField(max_length=32, null=True, blank=True)
    attack_vector = models.CharField(max_length=256, null=True, blank=True)

    affected_entities = models.JSONField(default=list, blank=True)
    iocs = models.JSONField(default=dict, blank=True)
    osivault_defense = models.JSONField(default=dict, blank=True)

    class Meta:
        db_table = "osivault_cyber_threat_articles"
        ordering = ["-published_at"]
        indexes = [
            models.Index(fields=["-published_at", "severity"], name="idx_threat_pub_sev"),
            models.Index(fields=["category", "-published_at"], name="idx_threat_cat_pub"),
            models.Index(fields=["hour_slot", "-published_at"], name="idx_threat_slot_pub"),
            models.Index(fields=["source", "-published_at"], name="idx_threat_src_pub"),
            models.Index(fields=["week_identifier", "-published_at"], name="idx_threat_week_pub"),
            models.Index(fields=["cve"], name="idx_threat_cve"),
        ]

    def save(self, *args, **kwargs):
        if self.published_at and not self.week_identifier:
            iso_calendar = self.published_at.isocalendar()
            self.iso_year = iso_calendar[0]
            self.iso_week = iso_calendar[1]
            self.week_identifier = f"{self.iso_year}-W{self.iso_week:02d}"
        super().save(*args, **kwargs)

    def __str__(self):
        return f"[{self.severity}] {self.title[:60]} ({self.source})"

    @property
    def relative_time(self) -> str:
        diff = timezone.now() - self.published_at
        mins = int(diff.total_seconds() / 60)
        if mins < 1:
            return "Just now"
        if mins < 60:
            return f"{mins} mins ago"
        hours = int(mins / 60)
        if hours < 24:
            return f"{hours} hours ago"
        days = int(hours / 24)
        return f"{days} days ago"

    def to_api_dict(self, active_hour_slot=None):
        return {
            "id": self.slug_id or str(self.id),
            "batchIndex": self.batch_index,
            "hourSlot": self.hour_slot,
            "hourWindow": self.hour_window,
            "ingestedAt": self.ingested_at.isoformat() if self.ingested_at else "",
            "isNewThisHour": bool(active_hour_slot and self.hour_slot == active_hour_slot),
            "weekIdentifier": self.week_identifier,
            "title": self.title,
            "summary": self.summary,
            "fullAnalysis": self.full_analysis,
            "category": self.category,
            "severity": self.severity,
            "reliabilityScore": self.reliability_score,
            "source": self.source,
            "sourceUrl": self.source_url,
            "sourceType": self.source_type,
            "timestamp": self.published_at.isoformat() if self.published_at else "",
            "relativeTime": self.relative_time,
            "affectedEntities": self.affected_entities or [],
            "cve": self.cve,
            "cvssScore": self.cvss_score,
            "mitreTactic": self.mitre_tactic,
            "mitreId": self.mitre_id,
            "attackVector": self.attack_vector,
            "isLiveFeed": self.is_live_feed,
            "noveltyStatus": self.novelty_status,
            "iocs": self.iocs or {},
            "osivaultDefense": self.osivault_defense or {},
        }


class ThreatIngestionLog(models.Model):
    """
    Auditing ledger for every automated threat ingestion cycle.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    cycle_id = models.CharField(max_length=64, db_index=True)
    hour_slot = models.CharField(max_length=32, db_index=True)
    feed_sources_checked = models.JSONField(default=list)
    total_fetched = models.PositiveIntegerField(default=0)
    new_articles_saved = models.PositiveIntegerField(default=0)
    existing_articles_updated = models.PositiveIntegerField(default=0)
    status = models.CharField(max_length=32, default="SUCCESS")
    duration_ms = models.PositiveIntegerField(default=0)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = "osivault_threat_ingestion_logs"
        ordering = ["-timestamp"]

    def __str__(self):
        return f"Ingestion Cycle {self.cycle_id} [{self.status}] - {self.new_articles_saved} saved in {self.duration_ms}ms"


class WeeklyThreatAnalysis(models.Model):
    """
    Weekly Comprehensive AI Threat Intelligence Ledger.
    Synthesizes all weekly ingested threats into a cohesive executive report,
    tracks exact JSON archive provenance, enforces idempotent anti-reprocess locks,
    and anchors the Top 20 threats in newest-first inbox order.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    week_id = models.CharField(max_length=16, unique=True, db_index=True, help_text="e.g. 2026-W48 (Mon-Sun)")
    week_title = models.CharField(max_length=256, default="")
    start_date = models.DateField(db_index=True)
    end_date = models.DateField(db_index=True)
    date_slot_label = models.CharField(max_length=128, blank=True, default="", db_index=True)

    news_json_path = models.CharField(max_length=512, blank=True, default="")
    solutions_json_path = models.CharField(max_length=512, blank=True, default="")
    input_articles_given_to_ai = models.PositiveIntegerField(default=0)
    hourly_captures_count = models.PositiveIntegerField(default=0)
    is_ai_processed = models.BooleanField(default=False, db_index=True)
    processed_at = models.DateTimeField(null=True, blank=True, db_index=True)

    total_threats_analyzed = models.PositiveIntegerField(default=0)
    critical_count = models.PositiveIntegerField(default=0)
    zero_days_discovered = models.PositiveIntegerField(default=0)
    mean_cvss = models.FloatField(default=8.8)

    executive_summary = models.TextField()
    ai_model_name = models.CharField(max_length=128, default="OSIVault ThreatAnalyzer AI v2.4 (Zero-Trust Synthesis)")
    status = models.CharField(max_length=32, default="COMPLETED")

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "osivault_weekly_threat_analyses"
        ordering = ["-start_date", "-processed_at", "-created_at"]

    def __str__(self):
        return f"Weekly Analysis {self.week_id} ({self.start_date} to {self.end_date}) - {self.total_threats_analyzed} Threats"

    def to_api_dict(self):
        return {
            "id": str(self.id),
            "weekId": self.week_id,
            "weekTitle": self.week_title or f"Weekly Cyber Intelligence Briefing ({self.week_id})",
            "startDate": self.start_date.isoformat(),
            "endDate": self.end_date.isoformat(),
            "dateRangeFormatted": self.date_slot_label or f"{self.start_date.strftime('%b %d, %Y')} - {self.end_date.strftime('%b %d, %Y')}",
            "dateSlotLabel": self.date_slot_label or f"{self.start_date.strftime('%a %b %d')} - {self.end_date.strftime('%a %b %d, %Y')}",
            "newsJsonPath": self.news_json_path,
            "solutionsJsonPath": self.solutions_json_path,
            "inputArticlesGivenToAi": self.input_articles_given_to_ai or self.total_threats_analyzed,
            "hourlyCapturesCount": self.hourly_captures_count,
            "isAiProcessed": self.is_ai_processed,
            "processedAt": self.processed_at.isoformat() if self.processed_at else self.created_at.isoformat(),
            "totalThreatsAnalyzed": self.total_threats_analyzed,
            "criticalCount": self.critical_count,
            "zeroDaysDiscovered": self.zero_days_discovered,
            "meanCvss": self.mean_cvss,
            "executiveSummary": self.executive_summary,
            "aiModelName": self.ai_model_name,
            "status": self.status,
            "createdAt": self.created_at.isoformat(),
            "topThreats": [
                t.to_api_dict()
                for t in self.top_threats.select_related("solution_blueprint").order_by("rank")
            ],
        }


class WeeklyTopThreat(models.Model):
    """
    Ranked Top 20 Cyber Threats isolated during a weekly analysis cycle.
    Stores full root cause ('why_attack_happened'), preventions, market gap,
    and deduplication URL so already-processed news is never reprocessed across weeks.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    weekly_analysis = models.ForeignKey(WeeklyThreatAnalysis, related_name="top_threats", on_delete=models.CASCADE)
    article = models.ForeignKey(CyberThreatArticle, null=True, blank=True, on_delete=models.SET_NULL, related_name="top_appearances")

    rank = models.PositiveIntegerField(default=1, db_index=True)
    title = models.CharField(max_length=512)
    category = models.CharField(max_length=64, db_index=True)
    severity = models.CharField(max_length=32, db_index=True)
    cvss_score = models.FloatField(default=9.0)
    cve = models.CharField(max_length=64, null=True, blank=True)
    mitre_id = models.CharField(max_length=32, null=True, blank=True)
    mitre_tactic = models.CharField(max_length=128, null=True, blank=True)

    detected_date = models.DateTimeField(db_index=True)
    date_slot = models.CharField(max_length=64, blank=True, default="", db_index=True)
    source_article_url = models.URLField(max_length=1024, blank=True, default="", db_index=True)
    attack_vector = models.CharField(max_length=256)
    affected_systems = models.JSONField(default=list, blank=True)

    novelty_classification = models.CharField(
        max_length=64,
        default="FIRST_SEEN_ZERO_DAY",
        help_text="FIRST_SEEN_ZERO_DAY | UNPRECEDENTED_VECTOR | MASS_CAMPAIGN | SUPPLY_CHAIN_MUTATION | NO_COMMERCIAL_FIX"
    )
    why_attack_happened = models.TextField(blank=True, default="", help_text="Root cause explaining why this attack succeeded")
    danger_factor_analysis = models.TextField(help_text="Why this incident made the top 20 list that week")
    market_gap_analysis = models.TextField(help_text="Commercial market shortfall and why legacy WAFs/EDRs failed")
    prevention_strategies = models.JSONField(default=list, blank=True, help_text="Step-by-step actionable prevention controls")

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "osivault_weekly_top_threats"
        ordering = ["weekly_analysis", "rank"]
        unique_together = ("weekly_analysis", "rank")

    def __str__(self):
        return f"[{self.weekly_analysis.week_id}] #{self.rank} - {self.title[:50]}"

    def to_api_dict(self):
        solution_data = None
        if hasattr(self, "solution_blueprint"):
            solution_data = self.solution_blueprint.to_api_dict()

        return {
            "id": str(self.id),
            "rank": self.rank,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "cvssScore": self.cvss_score,
            "cve": self.cve,
            "mitreId": self.mitre_id,
            "mitreTactic": self.mitre_tactic,
            "detectedDate": self.detected_date.isoformat(),
            "detectedDateFormatted": self.detected_date.strftime("%b %d, %Y • %H:%M UTC"),
            "dateSlot": self.date_slot,
            "sourceArticleUrl": self.source_article_url,
            "attackVector": self.attack_vector,
            "affectedSystems": self.affected_systems or [],
            "noveltyClassification": self.novelty_classification,
            "whyAttackHappened": self.why_attack_happened or self.danger_factor_analysis,
            "dangerFactorAnalysis": self.danger_factor_analysis,
            "marketGapAnalysis": self.market_gap_analysis,
            "preventionStrategies": self.prevention_strategies or [],
            "solution": solution_data,
        }


class OSIVaultMitigationBlueprint(models.Model):
    """
    Mathematical Zero-Trust Cryptographic Defense Engineered for Top Threats.
    Maintains full architectural specification and Python implementation code
    integrated directly into OSIVault's 8 core namespaces.
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    threat = models.OneToOneField(WeeklyTopThreat, related_name="solution_blueprint", on_delete=models.CASCADE)

    solution_title = models.CharField(max_length=256)
    target_module = models.CharField(max_length=32, db_index=True, help_text="fields | audit | auth | sftp | tokens | sign | watch")
    integration_status = models.CharField(
        max_length=64,
        default="INTEGRATED_CORE",
        help_text="INTEGRATED_CORE | PRODUCTION_SHIELD | PROTOTYPE_VERIFIED | RFC_SUBMITTED"
    )
    feasibility_rating = models.PositiveIntegerField(default=98, help_text="Percentage feasibility (e.g. 98%)")

    architectural_spec = models.TextField(help_text="Detailed technical blueprint of the mathematical fix")
    python_implementation_code = models.TextField(help_text="Executable Python code blueprint for OSIVault core")
    verification_test_code = models.TextField(blank=True, default="", help_text="Automated test suite verifying the fix")

    date_designed = models.DateTimeField(default=timezone.now, db_index=True)
    author_system = models.CharField(max_length=128, default="OSIVault Autonomous Defense Synthesis Engine")

    class Meta:
        db_table = "osivault_mitigation_blueprints"
        ordering = ["-date_designed"]

    def __str__(self):
        return f"[{self.target_module}] {self.solution_title[:60]}"

    def to_api_dict(self):
        return {
            "id": str(self.id),
            "solutionTitle": self.solution_title,
            "targetModule": self.target_module,
            "integrationStatus": self.integration_status,
            "feasibilityRating": self.feasibility_rating,
            "architecturalSpec": self.architectural_spec,
            "pythonImplementationCode": self.python_implementation_code,
            "verificationTestCode": self.verification_test_code,
            "dateDesigned": self.date_designed.isoformat(),
            "dateDesignedFormatted": self.date_designed.strftime("%b %d, %Y"),
            "authorSystem": self.author_system,
        }
