from django.urls import path
from .views import (
    NewsFeedAPIView,
    NewsDaemonStatusAPIView,
    WeeklyAnalysisAPIView,
    WeeklyAnalysisGenerateAPIView,
    AIStatusAPIView,
    AIConfigureAPIView,
)

urlpatterns = [
    path("", NewsFeedAPIView.as_view(), name="news-feed"),
    path("daemon-status/", NewsDaemonStatusAPIView.as_view(), name="news-daemon-status"),
    path("weekly/", WeeklyAnalysisAPIView.as_view(), name="weekly-analysis-latest"),
    path("weekly/generate/", WeeklyAnalysisGenerateAPIView.as_view(), name="weekly-analysis-generate"),
    path("weekly/<str:week_id>/", WeeklyAnalysisAPIView.as_view(), name="weekly-analysis-detail"),
    path("ai-status/", AIStatusAPIView.as_view(), name="news-ai-status"),
    path("ai-configure/", AIConfigureAPIView.as_view(), name="news-ai-configure"),
]
