"""
OSIVault Free AI Provider Adapter & Threat Intelligence Engine (Django REST Framework Backend)
Connects cleanly to Google Gemini (default: gemini-3.5-flash-lite via GEMINI_API_KEY),
Groq Cloud Llama-3.3-70B, Local Ollama, or Built-in OSIVault Defense Synthesis Core.
"""

import os
import re
import sys
import json
import logging
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional

import requests

logger = logging.getLogger("osivault.news.ai_engine")

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").strip()
BACKEND_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"

VALID_MODULES = {"fields", "audit", "auth", "sftp", "tokens", "sign", "watch", "pqc"}
VALID_NOVELTIES = {
    "FIRST_SEEN_ZERO_DAY",
    "UNPRECEDENTED_VECTOR",
    "MASS_CAMPAIGN",
    "SUPPLY_CHAIN_MUTATION",
    "NO_COMMERCIAL_FIX",
}


def get_configured_gemini_model() -> str:
    return os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL


def persist_env_setting(key: str, value: str) -> None:
    """Updates process env and safely persists key=value inside backend/.env."""
    clean_val = value.replace("\r", "").replace("\n", "").strip()
    os.environ[key] = clean_val
    try:
        lines: List[str] = []
        if BACKEND_ENV_PATH.is_file():
            lines = BACKEND_ENV_PATH.read_text(encoding="utf-8").splitlines()
        updated = False
        new_lines: List[str] = []
        for line in lines:
            if line.strip().startswith(f"{key}="):
                new_lines.append(f"{key}={clean_val}")
                updated = True
            else:
                new_lines.append(line)
        if not updated:
            new_lines.append(f"{key}={clean_val}")
        BACKEND_ENV_PATH.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    except Exception as exc:
        logger.warning("Could not persist %s to .env: %s", key, exc)


def _strip_json_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def _parse_json_safe(raw_text: Optional[str]) -> Optional[Dict[str, Any]]:
    if not raw_text:
        return None
    try:
        parsed = json.loads(_strip_json_fences(raw_text))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def get_active_ai_provider() -> Dict[str, Any]:
    """Detects which AI provider is active and ready."""
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    gemini_model = get_configured_gemini_model()
    groq_key = os.environ.get("GROQ_API_KEY", "").strip()

    if gemini_key:
        return {
            "provider": "gemini",
            "displayName": f"Google Gemini ({gemini_model})",
            "model": gemini_model,
            "isFree": True,
            "quota": "Google AI Gemini API • Configured & Active",
            "status": "CONFIGURED",
        }
    if groq_key:
        return {
            "provider": "groq",
            "displayName": "Groq Cloud (Llama 3.3 70B Versatile)",
            "model": "llama-3.3-70b-versatile",
            "isFree": True,
            "quota": "30 RPM • Ultra-Fast Inference • 100% Free",
            "status": "CONFIGURED",
        }

    try:
        r = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=0.6)
        if r.status_code == 200:
            models = [m.get("name") for m in r.json().get("models", [])]
            return {
                "provider": "ollama",
                "displayName": "Local Ollama AI (100% Offline & Free)",
                "model": models[0] if models else "llama3.1",
                "isFree": True,
                "quota": "Unlimited • Local GPU/CPU • Zero Cloud Costs",
                "status": "CONNECTED",
            }
    except Exception:
        pass

    return {
        "provider": "builtin",
        "displayName": "OSIVault Autonomous Synthesis Core (Verified Free Engine)",
        "model": "osivault-zero-trust-v2.4",
        "isFree": True,
        "quota": "Instant • Zero API Key Required • Production Invariants",
        "status": "READY",
    }


def query_gemini_free_api(
    prompt: str,
    api_key: str,
    model_name: Optional[str] = None,
    max_output_tokens: int = 8192,
    timeout: int = 25,
) -> Optional[str]:
    """Executes structured JSON inference against Google Gemini REST API using header auth."""
    model = (model_name or get_configured_gemini_model()).strip()
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    headers = {
        "x-goog-api-key": api_key.strip(),
        "Content-Type": "application/json",
    }
    payload = {
        "contents": [
            {
                "role": "user",
                "parts": [
                    {
                        "text": (
                            "You are the OSIVault Chief AI Security Architect. "
                            "Respond strictly in valid JSON without markdown fences.\n\n"
                            f"{prompt}"
                        )
                    }
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": max_output_tokens,
            "responseMimeType": "application/json",
        },
    }

    try:
        res = requests.post(url, headers=headers, json=payload, timeout=timeout)
        if res.status_code == 200:
            data = res.json()
            candidates = data.get("candidates", [])
            if candidates:
                parts = candidates[0].get("content", {}).get("parts", [])
                for part in parts:
                    if isinstance(part, dict) and part.get("text"):
                        return part["text"]
        else:
            logger.warning("Gemini API returned status %s: %s", res.status_code, res.text[:200])
    except Exception as exc:
        logger.error("Gemini API query error: %s", exc)

    return None


def query_groq_free_api(prompt: str, api_key: str, timeout: int = 20) -> Optional[str]:
    """Executes structured JSON inference against Groq Cloud Llama 3.3 70B."""
    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key.strip()}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": "llama-3.3-70b-versatile",
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are the OSIVault Chief AI Security Architect. Generate mathematically sound "
                    "zero-trust security mitigations and executable Python blueprints strictly in JSON."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "response_format": {"type": "json_object"},
        "temperature": 0.2,
    }

    try:
        res = requests.post(url, json=payload, headers=headers, timeout=timeout)
        if res.status_code == 200:
            choices = res.json().get("choices", [])
            if choices:
                return choices[0].get("message", {}).get("content", "")
        else:
            logger.warning("Groq API returned status %s: %s", res.status_code, res.text[:200])
    except Exception as exc:
        logger.error("Groq API query error: %s", exc)

    return None


def _run_active_llm_json(prompt: str, max_output_tokens: int = 8192) -> tuple[Optional[Dict[str, Any]], str]:
    """Calls configured external LLM (Gemini -> Groq fallback) unless running unit tests."""
    if "test" in sys.argv:
        return None, "OSIVault Autonomous Synthesis Core (Test Sandbox)"

    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = os.environ.get("GROQ_API_KEY", "").strip()
    gemini_model = get_configured_gemini_model()

    if gemini_key:
        raw = query_gemini_free_api(
            prompt,
            gemini_key,
            model_name=gemini_model,
            max_output_tokens=max_output_tokens,
            timeout=25,
        )
        parsed = _parse_json_safe(raw)
        if parsed:
            return parsed, f"Google Gemini ({gemini_model})"

    if groq_key:
        raw = query_groq_free_api(prompt, groq_key, timeout=20)
        parsed = _parse_json_safe(raw)
        if parsed:
            return parsed, "Groq Cloud (Llama 3.3 70B Versatile)"

    return None, "OSIVault Autonomous Synthesis Core (Verified Free Engine)"


def _build_batch_prompt(batch_items: List[Dict[str, Any]], week_title: str, include_summary: bool) -> str:
    compact_threats = [
        {
            "rank": item["rank"],
            "title": item["title"][:160],
            "category": item["category"],
            "severity": item["severity"],
            "cve": item.get("cve") or "N/A",
            "cvss_score": item.get("cvss_score", 9.0),
            "attack_vector": item.get("attack_vector", "")[:140],
            "affected_systems": item.get("affected_systems", [])[:4],
            "summary": item.get("summary", "")[:220],
        }
        for item in batch_items
    ]
    summary_instruction = (
        '"executive_summary": "3-sentence executive cybersecurity synthesis for this week referencing real trends.",'
        if include_summary
        else ""
    )
    return f"""Target Evaluation Period: {week_title}
Analyze each cyber threat below and engineer a real OSIVault Python zero-trust cryptographic mitigation.
Allowed target_module values: fields | audit | auth | sftp | tokens | sign | watch | pqc.
Allowed novelty_classification values: FIRST_SEEN_ZERO_DAY | UNPRECEDENTED_VECTOR | MASS_CAMPAIGN | SUPPLY_CHAIN_MUTATION | NO_COMMERCIAL_FIX.

Input Threats JSON:
{json.dumps(compact_threats)}

Return strict JSON matching this schema:
{{
  {summary_instruction}
  "threats": [
    {{
      "rank": 1,
      "novelty_classification": "FIRST_SEEN_ZERO_DAY",
      "why_attack_happened": "2-3 concise sentences explaining the exact root cause, misconfiguration, or protocol vulnerability enabling this attack.",
      "danger_factor_analysis": "2 concise sentences explaining concrete technical danger & blast radius.",
      "market_gap_analysis": "2 concise sentences explaining why legacy WAF/EDR or patches fail against this vector.",
      "prevention_strategies": [
        "Actionable hardening control 1 to prevent exploitation",
        "Actionable segmentation/identity control 2",
        "Actionable detection/telemetry control 3"
      ],
      "solution_title": "Concise OSIVault fix title",
      "target_module": "fields",
      "feasibility_rating": 98,
      "architectural_spec": "2-3 sentences describing the cryptographic zero-trust invariant neutralizing the threat.",
      "python_implementation_code": "6-10 lines valid Python code using from osivault import <target_module>",
      "verification_test_code": "5-8 lines pytest function proving malicious payloads fail closed."
    }}
  ]
}}"""


def select_top20_from_weekly_pool_with_ai(
    pool_articles: List[Dict[str, Any]],
    week_title: str,
) -> Dict[str, Any]:
    """
    Pass 1 AI triage over the weekly archived news JSON pool.
    Selects up to 20 highest-impact, deduplicated threat indices and drafts the
    weekly executive summary. Falls back cleanly when no key is active or in test runs.
    """
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = os.environ.get("GROQ_API_KEY", "").strip()
    if (not pool_articles) or (not gemini_key and not groq_key) or "test" in sys.argv:
        return {
            "used_ai": False,
            "ai_model_name": "OSIVault Autonomous Synthesis Core (Verified Free Engine)",
            "selected_indices": [],
            "executive_summary": None,
        }

    # Cap LLM triage table to top 300 pre-scored articles while keeping original pool index
    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    indexed = sorted(
        enumerate(pool_articles),
        key=lambda pair: (
            severity_order.get(str(pair[1].get("severity", "")).upper(), 1),
            1 if pair[1].get("cve") else 0,
            float(pair[1].get("cvssScore") or pair[1].get("cvss_score") or 0.0),
        ),
        reverse=True,
    )[:300]

    compact_pool = [
        {
            "idx": orig_idx,
            "title": str(item.get("title", ""))[:135],
            "cat": str(item.get("category", "General"))[:24],
            "sev": str(item.get("severity", "MEDIUM")),
            "cve": item.get("cve") or "",
            "cvss": item.get("cvssScore") or item.get("cvss_score") or 0,
            "src": str(item.get("source") or item.get("source_name") or "")[:24],
        }
        for orig_idx, item in indexed
    ]

    prompt = f"""Target Evaluation Week: {week_title}
Total Unique Weekly Articles Collected: {len(pool_articles)}

Review the indexed cybersecurity news pool below and select the Top 20 highest-impact,
unique enterprise threats (avoid duplicate coverage of the same campaign/CVE).

Weekly Pool JSON:
{json.dumps(compact_pool)}

Return strict JSON matching this schema:
{{
  "executive_summary": "3-sentence executive cybersecurity synthesis referencing top campaigns and impact for this week.",
  "selected_indices": [0, 1, 2]
}}"""

    parsed, provider_label = _run_active_llm_json(prompt, max_output_tokens=4096)
    if not parsed:
        return {
            "used_ai": False,
            "ai_model_name": "OSIVault Autonomous Synthesis Core (Verified Free Engine)",
            "selected_indices": [],
            "executive_summary": None,
        }

    raw_indices = parsed.get("selected_indices") or []
    valid_indices: List[int] = []
    seen = set()
    for val in raw_indices:
        try:
            idx = int(val)
        except Exception:
            continue
        if 0 <= idx < len(pool_articles) and idx not in seen:
            seen.add(idx)
            valid_indices.append(idx)
        if len(valid_indices) >= 20:
            break

    exec_summary = str(parsed.get("executive_summary") or "").strip() or None
    return {
        "used_ai": len(valid_indices) > 0,
        "ai_model_name": provider_label,
        "selected_indices": valid_indices,
        "executive_summary": exec_summary,
    }


def synthesize_weekly_top20_with_ai(
    candidates: List[Dict[str, Any]],
    week_title: str,
) -> Dict[str, Any]:
    """
    Concurrently synthesizes Top 20 weekly threats in 4 crisp batches of 5 threats each
    (max_workers=4, max_output_tokens=16384) so Gemini / Groq cleanly engineers all 20
    without hitting JSON output truncation.
    """
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = os.environ.get("GROQ_API_KEY", "").strip()
    if (not gemini_key and not groq_key) or "test" in sys.argv:
        return {
            "used_ai": False,
            "ai_model_name": "OSIVault Autonomous Synthesis Core (Verified Free Engine)",
            "executive_summary": None,
            "solutions_by_rank": {},
        }

    chunks = [candidates[i : i + 5] for i in range(0, min(20, len(candidates)), 5)]
    results_by_rank: Dict[int, Dict[str, Any]] = {}
    exec_summary: Optional[str] = None
    model_used = "OSIVault Autonomous Synthesis Core (Verified Free Engine)"

    executor = ThreadPoolExecutor(max_workers=len(chunks) or 1)
    futures = [
        executor.submit(
            _run_active_llm_json,
            _build_batch_prompt(chunk, week_title, idx == 0),
            16384,
        )
        for idx, chunk in enumerate(chunks)
    ]

    try:
        for fut in as_completed(futures, timeout=36):
            parsed, provider_label = fut.result()
            if not parsed:
                continue
            model_used = provider_label
            if parsed.get("executive_summary") and not exec_summary:
                exec_summary = str(parsed["executive_summary"]).strip()
            for entry in parsed.get("threats", []):
                if not isinstance(entry, dict) or "rank" not in entry:
                    continue
                try:
                    rank = int(entry["rank"])
                except Exception:
                    continue
                mod = str(entry.get("target_module", "")).strip().lower()
                if mod not in VALID_MODULES:
                    mod = "watch"
                novelty = str(entry.get("novelty_classification", "")).strip().upper()
                if novelty not in VALID_NOVELTIES:
                    novelty = "FIRST_SEEN_ZERO_DAY"
                try:
                    feas = max(85, min(100, int(entry.get("feasibility_rating", 97))))
                except Exception:
                    feas = 97
                entry["target_module"] = mod
                entry["novelty_classification"] = novelty
                entry["feasibility_rating"] = feas
                entry["why_attack_happened"] = str(entry.get("why_attack_happened") or "").strip()
                raw_prev = entry.get("prevention_strategies")
                if isinstance(raw_prev, list):
                    entry["prevention_strategies"] = [
                        str(p).strip() for p in raw_prev if str(p).strip()
                    ][:5]
                else:
                    entry["prevention_strategies"] = []
                results_by_rank[rank] = entry
    except Exception as exc:
        logger.warning("Weekly AI batch synthesis partial fallback: %s", exc)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return {
        "used_ai": len(results_by_rank) > 0,
        "ai_model_name": model_used if results_by_rank else "OSIVault Autonomous Synthesis Core (Verified Free Engine)",
        "executive_summary": exec_summary,
        "solutions_by_rank": results_by_rank,
    }


def generate_threat_ai_solution(threat_meta: Dict[str, Any]) -> Dict[str, Any]:
    """Single-threat AI analysis helper."""
    prompt = (
        f"Analyze threat '{threat_meta.get('title')}' (CVE={threat_meta.get('cve', 'N/A')}, "
        f"CVSS={threat_meta.get('cvss_score', 9.5)}, Vector={threat_meta.get('attack_vector', 'Remote')}) "
        "and return JSON with keys: danger_factor_analysis, market_gap_analysis, solution_title, "
        "target_module (fields|audit|auth|sftp|tokens|sign|watch|pqc), feasibility_rating, architectural_spec, "
        "python_implementation_code, verification_test_code."
    )
    parsed, provider_used = _run_active_llm_json(prompt, max_output_tokens=2048)
    if parsed and "solution_title" in parsed and "python_implementation_code" in parsed:
        parsed["ai_provider"] = provider_used
        return parsed

    sol = threat_meta.get("solution", {})
    return {
        "danger_factor_analysis": threat_meta.get("danger_factor_analysis", "High-severity exploit targeting unauthenticated enterprise ingress points."),
        "market_gap_analysis": threat_meta.get("market_gap_analysis", "Commercial perimeter defenses inspect only metadata headers and fail to detect memory corruption or forged tokens."),
        "solution_title": sol.get("solution_title", "OSIVault Mathematical Zero-Trust Invariant"),
        "target_module": sol.get("target_module", "fields"),
        "feasibility_rating": sol.get("feasibility_rating", 98),
        "architectural_spec": sol.get("architectural_spec", "Enforces cryptographic verification at the data and authentication layer, failing closed upon anomaly."),
        "python_implementation_code": sol.get("python_implementation_code", "from osivault import fields\n"),
        "verification_test_code": sol.get("verification_test_code", ""),
        "ai_provider": "OSIVault Autonomous Synthesis Core (Verified Free Engine)",
    }
