from django.urls import path
from .views import AvatarAPIView

urlpatterns = [
    path("", AvatarAPIView.as_view(), name="avatar-api"),
]
