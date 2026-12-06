import json
import logging
from django.contrib.auth import get_user_model, login
from django.http import JsonResponse, HttpResponse
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator

from osivault.audit import verify_chain
from osivault.webauthn.crypto import extract_rp_id_and_origin
from osivault.webauthn.models import OSIVaultWebAuthnAuditLog
from osivault.webauthn.operations import (
    complete_authentication,
    complete_registration,
    create_authentication_options,
    create_registration_options,
    delete_user_credential,
    list_user_credentials,
)

logger = logging.getLogger(__name__)
User = get_user_model()


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnRegisterOptionsView(View):
    """
    POST /GET: Returns WebAuthn registration options to register a new YubiKey.
    """

    def get(self, request):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Authentication required to register a security key."}, status=401)
        return self._handle(request)

    def post(self, request):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Authentication required to register a security key."}, status=401)
        return self._handle(request)

    def _handle(self, request):
        origin, rp_id = extract_rp_id_and_origin(request)
        try:
            options_dict = create_registration_options(user=request.user, rp_id=rp_id)
            return JsonResponse(options_dict)
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnRegisterVerifyView(View):
    """
    POST: Verifies attestation response from YubiKey and saves new hardware credential.
    """

    def post(self, request):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Authentication required."}, status=401)

        try:
            data = json.loads(request.body)
            origin, rp_id = extract_rp_id_and_origin(request)
            key_name = data.pop("name", "Security Key") if isinstance(data, dict) else "Security Key"

            credential = complete_registration(
                user=request.user,
                credential_data=data,
                origin=origin,
                rp_id=rp_id,
                key_name=key_name,
            )
            return JsonResponse({
                "success": True,
                "message": "YubiKey hardware key registered successfully.",
                "credential_id": str(credential.id),
                "name": credential.name,
            })
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnLoginOptionsView(View):
    """
    POST: Accepts user email/username and returns WebAuthn authentication challenge options.
    """

    def post(self, request):
        try:
            data = json.loads(request.body)
            identifier = data.get("email") or data.get("username") or data.get("identifier")
            if not identifier:
                return JsonResponse({"error": "User email or username is required."}, status=400)

            # Look up user by email or username
            user = None
            if hasattr(User.objects, "get_by_natural_key"):
                try:
                    user = User.objects.get_by_natural_key(identifier)
                except User.DoesNotExist:
                    pass
            if not user and hasattr(User, "email"):
                try:
                    user = User.objects.get(email=identifier)
                except User.DoesNotExist:
                    pass

            if not user:
                return JsonResponse({"error": "User account not found."}, status=404)

            origin, rp_id = extract_rp_id_and_origin(request)
            options_dict = create_authentication_options(user=user, rp_id=rp_id)
            return JsonResponse(options_dict)
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnLoginVerifyView(View):
    """
    POST: Verifies YubiKey assertion authentication response and logs user in.
    """

    def post(self, request):
        try:
            data = json.loads(request.body)
            identifier = data.get("email") or data.get("username") or data.get("identifier")
            if not identifier:
                return JsonResponse({"error": "User email or username is required."}, status=400)

            # Look up user
            user = None
            if hasattr(User.objects, "get_by_natural_key"):
                try:
                    user = User.objects.get_by_natural_key(identifier)
                except User.DoesNotExist:
                    pass
            if not user and hasattr(User, "email"):
                try:
                    user = User.objects.get(email=identifier)
                except User.DoesNotExist:
                    pass

            if not user:
                return JsonResponse({"error": "User account not found."}, status=404)

            origin, rp_id = extract_rp_id_and_origin(request)

            verified, credential = complete_authentication(
                user=user,
                credential_data=data,
                origin=origin,
                rp_id=rp_id,
            )

            # Log user into Django session
            login(request, user)

            return JsonResponse({
                "success": True,
                "message": "Authenticated via YubiKey Hardware Security Key.",
                "user_id": str(user.pk),
            })
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnCredentialsListView(View):
    """
    GET: Lists all registered YubiKey credentials for authenticated user.
    """

    def get(self, request):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Authentication required."}, status=401)
        creds = list_user_credentials(request.user)
        return JsonResponse({"success": True, "credentials": creds})


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnCredentialDeleteView(View):
    """
    DELETE: Deletes a registered YubiKey credential.
    """

    def delete(self, request, pk):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Authentication required."}, status=401)
        try:
            delete_user_credential(request.user, pk)
            return JsonResponse({"success": True, "message": "Security key deleted."})
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=400)


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnAuditIntegrityView(View):
    """
    GET: Returns cryptographic chain verification status for the dedicated WebAuthn audit log table.
    """

    def get(self, request):
        if not request.user.is_staff and not request.user.is_superuser:
            return JsonResponse({"error": "Staff/Admin privileges required."}, status=403)

        report = verify_chain(OSIVaultWebAuthnAuditLog)
        return JsonResponse({
            "is_intact": report.is_intact,
            "total_count": report.total_count,
            "current_key_count": report.current_key_count,
            "previous_key_count": report.previous_key_count,
            "failed_pk": report.failed_pk,
            "failure_reason": report.failure_reason,
        })


@method_decorator(csrf_exempt, name="dispatch")
class WebAuthnLoginTemplateView(View):
    """
    GET: Serves an out-of-the-box, beautifully styled YubiKey Hardware Login Page UI.
    Requires zero template setup by the developer!
    """

    def get(self, request):
        html_content = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>OSIVault - YubiKey Hardware Security Login</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    @keyframes pulse-glow {
      0% { transform: scale(0.96); opacity: 0.7; }
      50% { transform: scale(1.1); opacity: 0.3; }
      100% { transform: scale(0.96); opacity: 0.7; }
    }
    .pulse-glow { animation: pulse-glow 2.5s infinite ease-in-out; }
  </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-4 font-sans">
  <div class="max-w-md w-full bg-slate-900 border border-slate-800 rounded-3xl p-8 shadow-2xl relative overflow-hidden backdrop-blur-xl">
    <div class="flex items-center justify-between border-b border-slate-800 pb-4 mb-6">
      <div class="flex items-center space-x-3">
        <div class="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 font-bold text-xs">
          <svg class="w-5 h-5 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg>
        </div>
        <div>
          <h2 class="font-bold text-lg text-white leading-tight">OSIVault</h2>
          <p class="text-xs text-slate-400">Hardware Security Key Authentication</p>
        </div>
      </div>
      <span class="px-3 py-1 text-[10px] font-bold tracking-wider rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 uppercase">
        HMAC Protected
      </span>
    </div>

    <div id="step-identifier" class="space-y-4">
      <h3 class="text-xl font-bold text-white text-center mb-1">Enterprise Sign In</h3>
      <p class="text-xs text-slate-400 text-center mb-4">Enter your account email or username to trigger YubiKey verification</p>
      
      <div>
        <label class="block text-xs font-semibold text-slate-300 mb-1">Email or Username</label>
        <input type="text" id="user-identifier" placeholder="user@company.com" class="w-full px-4 py-3 bg-slate-950 border border-slate-800 rounded-xl text-sm focus:outline-none focus:border-emerald-500 text-white transition">
      </div>
      
      <button onclick="requestChallenge()" class="w-full py-3.5 px-4 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-xl transition shadow-lg shadow-emerald-600/20 text-sm">
        Continue to Security Key
      </button>

      <div id="error-msg" class="text-xs text-red-400 text-center font-medium min-h-[1rem]"></div>
    </div>

    <div id="step-hardware" class="text-center py-4 hidden">
      <div class="relative w-24 h-24 mx-auto mb-4 flex items-center justify-center">
        <div class="absolute inset-0 rounded-full bg-emerald-500/20 pulse-glow"></div>
        <div class="w-20 h-20 rounded-full bg-slate-950 border border-emerald-500/40 flex items-center justify-center shadow-inner relative z-10">
          <svg class="w-10 h-10 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"/></svg>
        </div>
      </div>
      <h3 class="text-lg font-bold text-white mb-1">Touch your YubiKey</h3>
      <p class="text-xs text-slate-400 mb-6 px-2">Touch the gold contact ring on your YubiKey or NFC security key to complete login.</p>
      <div id="hardware-status" class="text-xs text-emerald-400 font-medium">Waiting for hardware touch...</div>
    </div>

    <div id="step-success" class="text-center py-6 hidden">
      <div class="w-16 h-16 rounded-full bg-emerald-500/20 border border-emerald-500 flex items-center justify-center mx-auto mb-4 text-emerald-400">
        <svg class="w-8 h-8 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>
      </div>
      <h3 class="text-xl font-bold text-emerald-400 mb-1">Login Verified!</h3>
      <p class="text-xs text-slate-400">Hardware Assertion & Sign Counter Certified</p>
    </div>

    <div class="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-500">
      <span>Protected by OSIVault WebAuthn</span>
      <span>FIDO2 Level 3</span>
    </div>
  </div>

  <script>
    async function requestChallenge() {
      const identifier = document.getElementById('user-identifier').value.trim();
      const errorDiv = document.getElementById('error-msg');
      errorDiv.innerText = '';

      if (!identifier) {
        errorDiv.innerText = 'Please enter your email or username.';
        return;
      }

      try {
        const res = await fetch('../login/options/', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier })
        });
        const data = await res.json();
        if (data.error) {
          errorDiv.innerText = data.error;
          return;
        }

        document.getElementById('step-identifier').classList.add('hidden');
        document.getElementById('step-hardware').classList.remove('hidden');

        // WebAuthn Browser Prompt
        const challengeBytes = Uint8Array.from(atob(data.challenge.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
        const allowCreds = (data.allowCredentials || []).map(c => ({
          ...c,
          id: Uint8Array.from(atob(c.id.replace(/-/g, '+').replace(/_/g, '/')), ch => ch.charCodeAt(0))
        }));

        const credential = await navigator.credentials.get({
          publicKey: {
            challenge: challengeBytes,
            allowCredentials: allowCreds,
            rpId: data.rpId || window.location.hostname
          }
        });

        // Verify Assertion Response
        const verifyRes = await fetch('../login/verify/', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            identifier,
            id: credential.id,
            rawId: btoa(String.fromCharCode(...new Uint8Array(credential.rawId))),
            response: {
              clientDataJSON: btoa(String.fromCharCode(...new Uint8Array(credential.response.clientDataJSON))),
              authenticatorData: btoa(String.fromCharCode(...new Uint8Array(credential.response.authenticatorData))),
              signature: btoa(String.fromCharCode(...new Uint8Array(credential.response.signature))),
              userHandle: credential.response.userHandle ? btoa(String.fromCharCode(...new Uint8Array(credential.response.userHandle))) : null
            },
            type: credential.type
          })
        });

        const verifyData = await verifyRes.json();
        if (verifyData.success) {
          document.getElementById('step-hardware').classList.add('hidden');
          document.getElementById('step-success').classList.remove('hidden');
          setTimeout(() => { window.location.href = '/'; }, 1500);
        } else {
          document.getElementById('hardware-status').innerText = verifyData.error || 'Authentication failed.';
        }
      } catch (err) {
        errorDiv.innerText = 'Security Key authentication cancelled or failed: ' + err.message;
        document.getElementById('step-hardware').classList.add('hidden');
        document.getElementById('step-identifier').classList.remove('hidden');
      }
    }
  </script>
</body>
</html>"""
        return HttpResponse(html_content)
