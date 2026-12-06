"""
OSIVault Auth URL Configurations
Routes FIDO2 WebAuthn & YubiKey Hardware endpoints.
"""
from django.urls import path, include

app_name = "osivault_auth"

urlpatterns = [
    # Include all webauthn endpoints (login, register, credentials, audit)
    path("", include("osivault.webauthn.urls")),
]
