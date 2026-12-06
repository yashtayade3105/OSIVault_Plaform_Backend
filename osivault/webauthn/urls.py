from django.urls import path
from osivault.webauthn import views

app_name = "osivault_webauthn"

urlpatterns = [
    # YubiKey Registration Endpoints
    path("register/options/", views.WebAuthnRegisterOptionsView.as_view(), name="register_options"),
    path("register/verify/", views.WebAuthnRegisterVerifyView.as_view(), name="register_verify"),

    # YubiKey Authentication Endpoints
    path("login/options/", views.WebAuthnLoginOptionsView.as_view(), name="login_options"),
    path("login/verify/", views.WebAuthnLoginVerifyView.as_view(), name="login_verify"),
    path("login/ui/", views.WebAuthnLoginTemplateView.as_view(), name="login_ui"),

    # Security Key Management Endpoints
    path("credentials/", views.WebAuthnCredentialsListView.as_view(), name="credentials_list"),
    path("credentials/<uuid:pk>/", views.WebAuthnCredentialDeleteView.as_view(), name="credential_delete"),

    # Dedicated WebAuthn Cryptographic Audit Verification Endpoint
    path("audit/verify/", views.WebAuthnAuditIntegrityView.as_view(), name="audit_verify"),
]
