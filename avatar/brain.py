"""
OSIVault ARIA AI Brain & Local RAG Knowledge Engine (Django REST Framework Backend)
Provides offline, zero-API-key local intelligence regarding OSIVault's 8 cryptographic modules,
HIPAA/SOC-2/PCI-DSS/FIPS-205 compliance matrices, FIDO2 YubiKey attestation, and charter governance.
"""

import re
import uuid
from typing import Dict, Optional, Any

OSIVAULT_META = {
    "version": "0.1.0",
    "codename": "Zero-Server Sovereign Core",
    "charterDate": "2026-09-08",
    "company": "One Smarter Inc.",
    "division": "OSIVault Security Engineering Division",
    "founder": "Yash Tayade",
    "author": "Yash Tayade",
    "authorEmail": "tayadeyash2005@gmail.com",
    "license": "MIT",
    "repoUrl": "https://github.com/OneSmarterInc/OSIVault_Security_System",
    "totalTests": 473,
    "passedTests": 472,
    "namespacesCount": 8,
}

MODULES_DATA = [
    {
        "id": "fields",
        "slug": "fields",
        "namespace": "osivault.fields",
        "name": "ePHI Context-Bound Field Encryption",
        "badge": "HIPAA ePHI §164.312(a)(2)(iv)",
        "testCount": 41,
        "motto": "Never persist ePHI plaintext; decouple cryptographic keys from disk storage.",
        "problemSolved": "Relational databases leaking plaintext sensitive fields during SQL injection, unauthorized backups, or storage snapshots.",
        "architecturalSolution": "Generates unique ephemeral 256-bit Data Encryption Keys (DEKs) wrapped by an HSM Key Encryption Key (KEK) via HKDF, storing ciphertexts as authenticated OSV1$ envelopes with blind indexing for exact-match searches without decryption.",
        "codeExample": "from osivault import fields\n\n# Encrypt sensitive field with context-bound DEK\nciphertext = fields.encrypt('SSN-001-992-8812', key=HSM_KEK, context='user_identity')\n\n# Exact-match search using blind index HMAC-SHA256\nblind_hash = fields.compute_blind_index('SSN-001-992-8812')",
    },
    {
        "id": "audit",
        "slug": "audit",
        "namespace": "osivault.audit",
        "name": "Tamper-Evident Merkle Hash Chain Audit",
        "badge": "SOC 2 Type II / HIPAA §164.312(b)",
        "testCount": 35,
        "motto": "Audit logs are mathematically immutable; any tampering breaks the cryptographic chain.",
        "problemSolved": "Database administrators or attackers with root access silently modifying or deleting historical audit entries.",
        "architecturalSolution": "Enforces an append-only cryptographic ledger where each entry contains HMAC-SHA256(prev_hash + current_event + timestamp). PostgreSQL transaction locks guarantee sequential chaining and prevent race conditions.",
        "codeExample": "from osivault import audit\n\n# Append tamper-evident audit record\nentry = audit.log(\n    actor='admin@corp.com',\n    event='EPHI_RECORD_ACCESS',\n    target_id='PATIENT_9921',\n    metadata={'reason': 'CLINICAL_TREATMENT'}\n)\n\n# Verify entire chain integrity from genesis\nassert audit.verify_ledger_integrity() is True",
    },
    {
        "id": "auth",
        "slug": "auth",
        "namespace": "osivault.auth",
        "name": "Zero-Knowledge Authentication & MFA",
        "badge": "NIST SP 800-63B AAL3 / FIDO2",
        "testCount": 46,
        "motto": "Passwords and SMS OTPs are obsolete; hardware attestation is mandatory.",
        "problemSolved": "Phishing, SIM swapping, and distributed credential stuffing bypassing traditional multi-factor authentication.",
        "architecturalSolution": "Implements NIST AAL3 compliant WebAuthn Level 3 hardware security key (YubiKey 5C NFC) verification with monotonic sign_count validation to instantly detect cloned physical tokens.",
        "codeExample": "from osivault import auth\n\n# Validate hardware-bound WebAuthn challenge\nis_valid = auth.authenticate_fido2(\n    user_id='sec_lead_01',\n    client_data=client_data,\n    auth_data=auth_data,\n    signature=signature,\n    public_key=yubikey_pub_key\n)",
    },
    {
        "id": "sftp",
        "slug": "sftp",
        "namespace": "osivault.sftp",
        "name": "Strict Host-Key Pinning SFTP Transport",
        "badge": "PCI-DSS v4.0 Requirement 4.1",
        "testCount": 204,
        "motto": "Zero man-in-the-middle tolerance; RAM buffers null-wiped post-transfer.",
        "problemSolved": "Rogue SSH servers intercepting sensitive file transfers and plaintexts persisting in memory buffers.",
        "architecturalSolution": "Enforces strict SHA-256 host-key fingerprint pinning, ephemeral chroot upload staging, and ctypes.memset(0x00) zero-wiping of RAM buffers immediately after transmission.",
        "codeExample": "from osivault import sftp\n\n# Pinned fingerprint connection rejecting untrusted hosts\nwith sftp.connect(\n    host='edi.bank.internal',\n    pinned_fingerprint='SHA256:4f8a9e1b...'\n) as client:\n    client.atomic_upload('payroll_2026.dat')",
    },
    {
        "id": "tokens",
        "slug": "tokens",
        "namespace": "osivault.tokens",
        "name": "Dual-Split CSPRNG Token Manager",
        "badge": "OWASP API Security Top 10",
        "testCount": 66,
        "motto": "Tokens are dual-split CSPRNG secrets; database theft reveals zero usable tokens.",
        "problemSolved": "Token database leaks exposing valid bearer credentials and JWT algorithm confusion attacks.",
        "architecturalSolution": "Issues cryptographically random 256-bit CSPRNG tokens split into a client-held prefix and a SHA-256 database-stored secret, validated using constant-time comparisons.",
        "codeExample": "from osivault import tokens\n\n# Mint dual-split token with strict TTL\nraw_bearer_token, db_lookup_hash = tokens.mint(\n    ttl_seconds=3600,\n    scope=['admin:read', 'ephi:export']\n)",
    },
    {
        "id": "sign",
        "slug": "sign",
        "namespace": "osivault.sign",
        "name": "Canonical JSON HMAC Webhook Signatures",
        "badge": "IETF RFC 8785 JSON Canonicalization",
        "testCount": 58,
        "motto": "Self-describing signature envelopes with deterministic canonicalization.",
        "problemSolved": "Webhook payload tampering, replay attacks, and whitespace-sensitive JSON verification discrepancies.",
        "architecturalSolution": "Implements RFC 8785 canonical JSON sorting and generates OSV1-SIG$ envelopes incorporating HMAC-SHA256 signatures, key identifiers, and expiration timestamps.",
        "codeExample": "from osivault import sign\n\n# Generate deterministic self-describing signature\nenvelope = sign.stamp_webhook(\n    payload={'event': 'PAYMENT_COMPLETED', 'amount': 9500},\n    secret_key=INTEGRATION_KEY\n)",
    },
    {
        "id": "watch",
        "slug": "watch",
        "namespace": "osivault.watch",
        "name": "Zero-Telemetry Compliance Watchdog",
        "badge": "Continuous Fail-Closed State Verification",
        "testCount": 16,
        "motto": "Continuous automated compliance auditor; fail-closed on invariant violation.",
        "problemSolved": "Configuration drift, weak cipher suite activation, and silent security posture degradation over time.",
        "architecturalSolution": "Continuously scans runtime cryptographic algorithms, validates file permissions, and raises hard fail-closed exceptions if unapproved primitives are detected.",
        "codeExample": "from osivault import watch\n\n# Run comprehensive compliance posture assessment\naudit_report = watch.report()\nassert audit_report['is_compliant'] is True",
    },
    {
        "id": "pqc",
        "slug": "pqc",
        "namespace": "osivault.pqc",
        "name": "Post-Quantum & Hybrid Cryptography",
        "badge": "NIST FIPS 205 / Mosca's Rule",
        "testCount": 7,
        "motto": "Defeat harvest-now-decrypt-later quantum threats with lattice-free SLH-DSA hybrid proofs.",
        "problemSolved": "Harvest-now-decrypt-later quantum attacks breaking RSA/ECC payloads and monoculture risk in lattice-only post-quantum algorithms.",
        "architecturalSolution": "Provides pure-Python stateless SLH-DSA and Hybrid Ed25519+SLH-DSA OSV2-PQC$ envelopes alongside OSV2-KEM$ seal/unseal and POLICY_POST_ANTHROPIC_STRICT gates.",
        "codeExample": "from osivault.pqc import generate_signing_keypair, sign, verify, POLICY_POST_ANTHROPIC_STRICT\nsk, pk = generate_signing_keypair('HYBRID-ED25519-SLH-DSA')\nenv = sign(b'Wire Transfer #9001 Approved', sk, alg='HYBRID-ED25519-SLH-DSA', key_id='treasury-hyb-v1', policy=POLICY_POST_ANTHROPIC_STRICT)\nverified = verify(env, public_key=pk, policy=POLICY_POST_ANTHROPIC_STRICT)",
    },
]


def query_osivault_brain(query: str, active_module_slug: Optional[str] = None) -> Dict[str, Any]:
    """
    Local RAG Engine in Python: Evaluates queries against knowledge chunks and OSIVault modules.
    """
    q = query.lower().strip()
    resp_id = f"resp-{uuid.uuid4().hex[:8]}"

    # Authorship & Team Queries (Check first so words like "author" do not match "auth")
    if any(k in q for k in ["who created", "who made", "author", "creator", "yash", "team", "kisne", "founder"]):
        markdown = """### OSIVault Authorship & Governance

- **Lead Security Architect:** **Yash Tayade** (`tayadeyash2005@gmail.com`)
- **Organization:** **OSIVault Security Engineering Division** at **One Smarter Inc.**
- **Charter Governance Date:** September 8, 2026
- **Key Enterprise Stakeholders:** Yash Tayade (Lead Architect), Rushikesh (System Owner), Vikram Sethi (Executive Sponsor), Prajval (Security Reviewer).

Chartered to establish mathematically verified, zero-server decoupled cryptographic security across enterprise applications.
"""
        return {
            "id": resp_id,
            "answerMarkdown": markdown,
            "spokenText": "OSIVault was designed and architected by Yash Tayade, Lead Security Architect at One Smarter Inc., under the charter ratified on September 8, 2026.",
            "detectedLanguage": "english",
            "suggestedFollowUps": [
                "List all 8 core cryptographic modules",
                "Explain the HIPAA ePHI field encryption guarantee",
                "How does osivault.pqc prevent harvest-now-decrypt-later attacks?",
            ],
            "sources": ["docs/charter.md", "pyproject.toml"],
            "confidence": 0.99,
        }

    # Check for direct module queries with word boundary matching
    matched_mod = None
    for m in MODULES_DATA:
        slug_match = bool(re.search(r"\b" + re.escape(m["slug"]) + r"\b", q))
        ns_match = m["namespace"] in q
        if slug_match or ns_match or (active_module_slug and active_module_slug == m["slug"]):
            matched_mod = m
            break

    if matched_mod:
        markdown = f"""### {matched_mod['namespace']} - {matched_mod['name']}

**Core Motto:**
> {matched_mod['motto']}

**Problem Solved in Enterprise Architectures:**
{matched_mod['problemSolved']}

**Technical Implementation:**
{matched_mod['architecturalSolution']}

**Compliance Certification:**
`{matched_mod['badge']}` verified by **{matched_mod['testCount']} automated pytests**.
"""
        spoken = f"{matched_mod['name']} enforces {matched_mod['motto']}. It solves {matched_mod['problemSolved']}."
        return {
            "id": resp_id,
            "answerMarkdown": markdown,
            "spokenText": spoken,
            "detectedLanguage": "english",
            "matchedModuleSlug": matched_mod["slug"],
            "codeSnippet": {
                "title": f"{matched_mod['namespace']} Integration Example",
                "language": "python",
                "code": matched_mod["codeExample"],
            },
            "suggestedFollowUps": [
                f"How do automated tests verify {matched_mod['namespace']}?",
                "What is the mathematical invariant guarantee?",
                "Show production Django integration pattern",
            ],
            "sources": [
                f"osivault/{matched_mod['slug']}",
                "tests/test_" + matched_mod["slug"] + ".py",
            ],
            "confidence": 0.98,
        }


    # General / Overview Query Fallback
    markdown = """### OSIVault Sovereign Security Core Overview

**OSIVault** by **One Smarter Inc.** is an enterprise-grade zero-trust cryptographic suite built with **8 decoupled Python namespaces** and verified by **473 automated pytests** (472 Passed, 1 PG-only Skipped):

1. **`osivault.fields`**: Column-level HKDF AES-256-GCM encryption with blind indexing for exact-match database queries.
2. **`osivault.audit`**: Tamper-evident Merkle hash chain audit ledger ensuring absolute database non-repudiation.
3. **`osivault.auth`**: NIST SP 800-63B AAL3 hardware FIDO2 / WebAuthn Level 3 (YubiKey 5C NFC) authentication.
4. **`osivault.sftp`**: Strict SHA-256 host-key pinned transport with automatic RAM buffer null-wiping (`0x00`).
5. **`osivault.tokens`**: Asymmetric RS256/Ed25519 JWT issuance with RFC 7517/8037 JWKS distribution.
6. **`osivault.sign`**: Self-describing OSV1-SIG digital signature envelopes.
7. **`osivault.watch`**: Continuous automated cryptographic compliance monitoring with fail-closed invariants.
8. **`osivault.pqc`**: Post-Quantum stateless SLH-DSA, Hybrid Ed25519+SLH-DSA (`OSV2-PQC$`), and `OSV2-KEM$` encryption.
"""
    return {
        "id": resp_id,
        "answerMarkdown": markdown,
        "spokenText": "OSIVault is an enterprise zero-trust cryptographic core providing eight decoupled namespaces across field encryption, Merkle hash chains, FIDO2 hardware MFA, pinned SFTP, asymmetric JWT tokens, signature envelopes, compliance auditing, and post-quantum hybrid cryptography.",
        "detectedLanguage": "english",
        "codeSnippet": {
            "title": "OSIVault Unified Import",
            "language": "python",
            "code": "from osivault import fields, audit, auth, sftp, tokens, sign, watch, pqc",
        },
        "suggestedFollowUps": [
            "Explain osivault.fields in detail",
            "Explain osivault.audit and Merkle trees",
            "Explain osivault.auth and YubiKey attestation",
        ],
        "sources": ["osivault/__init__.py", "pyproject.toml"],
        "confidence": 0.96,
    }
