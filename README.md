# OSIVault Enterprise Security Backend (`v0.1.0`)

**Production Django REST Framework + Celery Autonomous Security Core** powering the OSIVault Enterprise SaaS Platform by **One Smarter Inc.**

> **Cryptographic Library Repository:** [https://github.com/OneSmarterInc/OSIVault_Security_System](https://github.com/OneSmarterInc/OSIVault_Security_System)  
> **Frontend Repository:** [https://github.com/yashtayade3105/OSIVault_Platform](https://github.com/yashtayade3105/OSIVault_Platform)  
> **Stack:** Django `6.1` | Django REST Framework `3.18` | Celery `5.6` + Redis | SQLite WAL / PostgreSQL | Gunicorn + WhiteNoise

---

## Table of Contents

- [Core Architecture Overview](#core-architecture-overview)
- [Service & App Modules](#service--app-modules)
- [Autonomous Pipelines (Hourly Threat Wire & Weekly AI Solutions)](#autonomous-pipelines-hourly-threat-wire--weekly-ai-solutions)
- [API Endpoint Reference](#api-endpoint-reference)
- [Directory Structure](#directory-structure)
- [Environment Configuration](#environment-configuration)
- [Local Development Setup](#local-development-setup)
- [Verification & Automated Test Suite](#verification--automated-test-suite)
- [Production Deployment Guide (Gunicorn + Celery + PostgreSQL)](#production-deployment-guide-gunicorn--celery--postgresql)
- [Governance & License](#governance--license)

---

## Core Architecture Overview

1. **Multi-Source Cyber Threat Intelligence Engine (`news`):**
   - Aggregates **317 curated cybersecurity feeds and free APIs** (`25` `CORE_CYBER_SOURCES` + `292` `EXTENDED_CYBER_SOURCES` across RSS 2.0, Atom 1.0, CISA KEV, CIRCL CVE, NIST NVD CVE, ThreatFox IOC, and Ransomware.live).
   - Executes fast concurrent shard ingestion with `(3.0s, 4.5s)` connect/read bounds and per-publisher diversity capping (`<= 3` per publisher on pass 1).
   - Guarantees **exactly 20 brand-new unseen articles per local hour** (`NEWS_WEEK_TIMEZONE`, default `Asia/Kolkata`), persisting permanently in DB while never overwriting existing rows' `hour_slot` (enabling strict `Latest -> Oldest` Gmail-style inbox stacking).

2. **Monday 12:01 AM Weekly AI Top-20 Synthesis (`weekly_service` & `ai_engine`):**
   - Appends every hourly batch atomically into Monday-to-Sunday JSON archives (`data/weekly_news/<week_id>/news_<week_id>.json`).
   - Triggers at Monday `00:01 IST` with distributed database claim locks (`status="PROCESSING"`) and `is_ai_processed=True` anti-reprocess locks.
   - Runs 2-pass LLM analysis via Google Gemini (`gemini-3.5-flash-lite`), Groq Cloud (`llama-3.3-70b-versatile`), Local Ollama, or Built-in OSIVault Synthesis Core: Pass 1 selects Top-20 unique threats; Pass 2 synthesizes root cause (`why_attack_happened`), danger & market gap analysis, prevention controls, and executable OSIVault Python solutions + pytest checks across all 8 modules (`fields`, `audit`, `auth`, `sftp`, `tokens`, `sign`, `watch`, `pqc`).
   - Stores immutable history in DB and week-wise JSON (`data/weekly_ai_solutions/<week_id>/solutions_<week_id>.json`).

3. **ARIA Local RAG Knowledge Engine (`avatar`):**
   - Zero-API-key Python RAG brain (`avatar/brain.py`) indexing all 8 OSIVault cryptographic namespaces, compliance mandates, and conformance breakdown (`473` tests: `472 Passed, 1 PG-only Skipped`).

4. **SaaS EDI X12 Vault & Embedded `osivault` Cryptographic Core (`edi_vault` & `osivault/*`):**
   - Full X12 EDI (`834`/`835`/`837`) ingestion (`parser.py`), `osivault.fields` field encryption & blind-index search, `osivault.audit` HMAC-SHA-256 Merkle chain verification, `osivault.sftp` encrypted storage, and `osivault.webauthn` FIDO2/TOTP hardware MFA portals.

---

## Service & App Modules

| App / Package | Responsibility |
| :--- | :--- |
| `osivault_server/` | Django settings, WAL SQLite / PostgreSQL wiring, CORS/HTTPS hardening, root URLs, WSGI/ASGI, Celery Beat app |
| `news/` | 317-source RSS/JSON ingestion, Gmail-order DB models, Celery tasks (`tasks.py`), fallback scheduler (`scheduler.py`), Weekly AI orchestrator |
| `avatar/` | `GET/POST /api/avatar/` RAG knowledge API backing the frontend ARIA 3D Presenter |
| `edi_vault/` | EDI document upload/parsing, AES-256-GCM at-rest vault encryption, blind-index member search, audit checkpoints |
| `osivault/fields` | Envelope field encryption (`OSV1$AES-256-GCM$`), HKDF DEK wrapping, HMAC blind indexes |
| `osivault/audit` | Append-only HMAC-SHA-256 Merkle hash-chain audit models, signals, PostgreSQL triggers & signed checkpoints |
| `osivault/auth` & `webauthn/` | WebAuthn Level 3 assertions (`rpId` derived dynamically), TOTP replay guard, recovery codes |
| `osivault/sftp` | AES-256-GCM (`OSIV`) file vault cryptography & superuser encrypted transfer helpers |
| `osivault/tokens`, `sign`, `watch` | Asymmetric RS256/Ed25519 JWT/JWKS, `OSV1-SIG` envelopes, compliance posture verification |

---

## Autonomous Pipelines (Hourly Threat Wire & Weekly AI Solutions)

Configured in [`osivault_server/celery.py`](osivault_server/celery.py) and [`news/tasks.py`](news/tasks.py) using `CELERY_TIMEZONE = Asia/Kolkata`:

| Schedule Name | Cron Schedule | Task | Purpose |
| :--- | :--- | :--- | :--- |
| `osivault-hourly-cyber-news-fetch` | `crontab(minute=0)` | `news.tasks.fetch_hourly_cyber_news_task` | Fetches exact `20` fresh unseen threat articles every top-of-hour |
| `osivault-hourly-quota-watchdog` | `crontab(minute="5,20,35,50")` | `news.tasks.ensure_current_hour_quota_task` | Self-healing `< 2ms` DB check ensuring current hour holds `20` items |
| `osivault-monday-weekly-ai-solutions` | `crontab(minute=1, hour=0, day_of_week="mon")` | `news.tasks.run_monday_weekly_ai_pipeline_task` | Rolls over weekly JSON & builds AI Top-20 solutions once per week |
| `osivault-weekly-ai-catchup` | `crontab(minute=2)` | `news.tasks.run_monday_weekly_ai_pipeline_task` | Safe hourly recovery check (skips locked `is_ai_processed=True` weeks) |

> **Dual-Mode Architecture:** Set `OSIVAULT_USE_CELERY_ONLY=True` with Redis in multi-worker production so Celery handles scheduling exclusively. Leave `OSIVAULT_USE_CELERY_ONLY=False` for single-container environments without Redis, and the built-in thread daemon (`news/scheduler.py`) activates automatically.

---

## API Endpoint Reference

### Core Health & Telemetry
- `GET /api/health/` — System operational health check & active endpoint index
- `GET /api/news/daemon-status/` — Scheduler status, Celery schedule list, active week archive progress & ingestion logs

### Cyber Wire & Weekly AI Solutions
- `GET /api/news/` — Returns stored articles sorted Gmail-style (`-hour_slot -> -is_live_feed -> -published_at`). Supports `?severity=`, `?category=`, `?search=`, `?forceRefresh=true`, `?all=true` (up to `2,500`)
- `GET /api/news/weekly/` & `GET /api/news/weekly/<week_id>/` — Newest-first processed Weekly AI Top-20 inbox + historical week metadata
- `POST /api/news/weekly/generate/` — Admin-triggered regeneration (guarded by `X-OSIVault-Admin-Token` when `OSIVAULT_ADMIN_TOKEN` is set)
- `GET /api/news/ai-status/` & `POST /api/news/ai-configure/` — Inspect & configure Gemini/Groq API providers (guarded by `X-OSIVault-Admin-Token`)

### ARIA RAG & Hardware Auth
- `GET /api/avatar/` & `POST /api/avatar/` — Module metadata, test totals, and natural-language module Q&A
- `GET /osivault/auth/api/user/mfa-status/` & `/osivault/auth/api/webauthn/assertion/options/` — FIDO2 WebAuthn status & dynamic `rpId` assertion options

### EDI Vault Operations
- `POST /api/documents/upload/`, `GET /api/documents/`, `GET /api/documents/<pk>/` — Encrypted EDI upload & detail inspection
- `GET /api/members/`, `GET /api/audit/`, `GET /api/dashboard/stats/` — EDI records, audit trail & analytics
- `GET /api/osivault/fields/inspect/`, `GET /api/osivault/sftp/superusers/`, `GET /api/osivault/audit/verify-chain/`

---

## Directory Structure

```text
backend/
├── .env.example                 # Production environment variable template
├── .gitignore                   # Excludes .env, venv, SQLite DBs, data archives & staticfiles
├── manage.py                    # Django CLI entry point
├── requirements.txt             # Pinned production & Celery/Gunicorn dependencies
├── avatar/                      # ARIA local RAG engine & API views
├── edi_vault/                   # X12 EDI parser, encrypted SFTP upload & analytics APIs
├── news/
│   ├── ai_engine.py             # Gemini / Groq / Ollama synthesis adapter
│   ├── feed_sources.py          # 317 curated cybersecurity RSS/Atom/JSON feeds
│   ├── feed_service.py          # Concurrent ingestion, deduplication & Gmail-order queries
│   ├── models.py                # CyberThreatArticle, ThreatIngestionLog, WeeklyThreatAnalysis, Blueprints
│   ├── scheduler.py             # Fallback background daemon for single-process deploys
│   ├── tasks.py                 # Celery Beat & Worker async tasks
│   ├── weekly_archive.py        # Atomic Monday-Sunday weekly JSON storage manager
│   └── weekly_service.py        # Anti-reprocess locks & Top-20 pipeline coordinator
├── osivault/                    # Embedded OSIVault Python cryptographic modules
└── osivault_server/
    ├── celery.py                # Celery Beat schedule & worker_ready bootstrap
    ├── settings.py              # PostgreSQL/WAL SQLite, WhiteNoise, CORS, HTTPS & Celery config
    └── urls.py                  # Root API routing
```

---

## Environment Configuration

Copy `.env.example` to `.env` (never commit `.env`):

```env
DJANGO_SECRET_KEY=replace-with-64-char-random-secret-key
DJANGO_DEBUG=False
DJANGO_ALLOWED_HOSTS=api.yourdomain.com,localhost,127.0.0.1
FRONTEND_URL=https://yourdomain.com
CORS_ALLOW_ALL_ORIGINS=False

# Admin guard for POST /api/news/ai-configure/ & /api/news/weekly/generate/
OSIVAULT_ADMIN_TOKEN=replace-with-strong-admin-token

# Required when DJANGO_DEBUG=False for osivault.audit HMAC ledger writes
OSIVAULT_AUDIT_CURRENT_KEY=replace-with-32-plus-char-hmac-audit-key
OSIVAULT_AUDIT_CURRENT_KEY_ID=k1-prod

# Weekly AI Engine (Gemini / Groq)
GEMINI_API_KEY=your-gemini-api-key
GEMINI_MODEL=gemini-3.5-flash-lite
NEWS_WEEK_TIMEZONE=Asia/Kolkata

# Redis + Celery Broker (enable OSIVAULT_USE_CELERY_ONLY=True with dedicated worker)
CELERY_BROKER_URL=redis://127.0.0.1:6379/0
CELERY_RESULT_BACKEND=redis://127.0.0.1:6379/0
OSIVAULT_USE_CELERY_ONLY=True

# Optional PostgreSQL Production Database (defaults to WAL SQLite if omitted)
DB_ENGINE=postgresql
PGDATABASE=osivault_db
PGUSER=postgres
PGPASSWORD=your-db-password
PGHOST=127.0.0.1
PGPORT=5432
```

---

## Local Development Setup

```bash
python -m venv venv
# Windows: venv\Scripts\activate | Linux/macOS: source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env

python manage.py migrate
python manage.py collectstatic --noinput
python manage.py runserver 0.0.0.0:8000
```

---

## Verification & Automated Test Suite

```bash
# Compile-check all Python modules
python -m compileall -q avatar edi_vault news osivault osivault_server

# Run schema & deployment readiness checks
python manage.py check
python manage.py makemigrations --check --dry-run

# Run backend unit tests (avatar RAG, cyber-wire DB/dedup, Monday AI lock, Celery Beat tasks)
python manage.py test avatar news edi_vault --verbosity=2
```

---

## Production Deployment Guide (Gunicorn + Celery + PostgreSQL)

1. Provision a PostgreSQL instance (or mount a persistent disk volume for WAL SQLite + `data/` JSON archives) and a Redis instance.
2. Set production environment variables from `.env.example` (including `DJANGO_DEBUG=False`, `FRONTEND_URL`, `OSIVAULT_AUDIT_CURRENT_KEY`, `GEMINI_API_KEY`, `CELERY_BROKER_URL`, and `OSIVAULT_USE_CELERY_ONLY=True`).
3. Run pre-start release commands:

```bash
python manage.py migrate --noinput
python manage.py collectstatic --noinput
```

4. Start processes:

```bash
# Option 1 — Multi-worker Web API + Dedicated Celery Worker & Beat (Recommended)
gunicorn osivault_server.wsgi:application --bind 0.0.0.0:8000 --workers 2 --threads 4
celery -A osivault_server worker -B --loglevel=info --concurrency=4

# Option 2 — Single-Container Deploy Without Redis (set OSIVAULT_USE_CELERY_ONLY=False)
gunicorn osivault_server.wsgi:application --bind 0.0.0.0:8000 --workers 1 --threads 8
```

---

## Governance & License

- **Organization:** One Smarter Inc. — OSIVault Security Engineering Division
- **Lead Author & Architect:** Yash Tayade (`tayadeyash2005@gmail.com`)
- **License:** MIT Enterprise License
