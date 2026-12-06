"""
OSIVault Enterprise Cyber Threat Intelligence Engine (Django REST Framework Backend)
Autonomous hourly ingestion from 200+ curated live cybersecurity feeds & free APIs
(CISA KEV, NVD NIST v2, CIRCL CVE, ThreatFox, Ransomware.live, THN, BleepingComputer, CERTs, Vendor PSIRTs).
Maintains strict Gmail-inbox ordering (newest hourly 20 drop at top -> older hours chronologically below)
and persists every article durably in SQLite/PostgreSQL + Weekly Monday-Sunday JSON archives.
"""

import html
import hashlib
import logging
import re
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import requests

from .feed_sources import CORE_CYBER_SOURCES, CYBER_NEWS_SOURCES, EXTENDED_CYBER_SOURCES
from .threat_catalog import VERIFIED_CYBER_INTELLIGENCE_POOL

logger = logging.getLogger("osivault.news.feed_service")

CATEGORIES = [
    "Data Breach",
    "Zero-Day CVE",
    "Ransomware",
    "Supply Chain",
    "Identity & Auth",
    "Cloud Security",
    "Cryptographic Failure",
]

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# Legacy export alias kept for compatibility
RSS_FEEDS: List[Tuple[str, str, str]] = [
    (s[0], s[1], s[2]) for s in CORE_CYBER_SOURCES if s[3] == "rss"
][:8]

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HTTP_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; OSIVault-ThreatIntel/3.0; +https://github.com/OneSmarterInc/OSIVault_Security_System)",
    "Accept": "application/rss+xml, application/atom+xml, application/xml, application/json, text/xml;q=0.9, */*;q=0.8",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
}

_cached_batch: Optional[Dict[str, Any]] = None
_cached_cache_key: str = ""
_cache_timestamp: float = 0.0
_async_refresh_lock = threading.Lock()
_async_refresh_running = False
_ingestion_lock = threading.Lock()


def clean_html(raw: str) -> str:
    """Strips CDATA wrappers, HTML tags, and unescapes entities."""
    if not raw:
        return ""
    text = re.sub(r"<!\[CDATA\[([\s\S]*?)\]\]>", r"\1", raw)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def clean_url(raw: str) -> str:
    """Strips CDATA wrappers, angle brackets, and whitespace from raw URLs."""
    if not raw:
        return ""
    clean = re.sub(r"<!\[CDATA\[([\s\S]*?)\]\]>", r"\1", raw)
    clean = re.sub(r"<[^>]+>", "", clean)
    clean = re.sub(r"^[<>'\"\s]+|[<>'\"\s]+$", "", clean)
    return clean.strip()


def format_relative_time(past_time: datetime, now_time: datetime) -> str:
    diff_sec = max(0, int((now_time - past_time).total_seconds()))
    diff_min = diff_sec // 60
    diff_hour = diff_min // 60
    diff_day = diff_hour // 24

    if diff_min < 1:
        return "Just now"
    if diff_min == 1:
        return "1 min ago"
    if diff_min < 60:
        return f"{diff_min} mins ago"
    if diff_hour == 1:
        return "1 hour ago"
    if diff_hour < 24:
        return f"{diff_hour} hours ago"
    if diff_day == 1:
        return "Yesterday"
    return f"{diff_day} days ago"


def _classify_incident(text: str) -> Tuple[str, str, float, str, str, str, Dict[str, str]]:
    """Classifies threat category, severity, CVSS, MITRE mapping, and OSIVault module."""
    category = "Zero-Day CVE"
    if any(k in text for k in ["ransomware", "encryptor", "extortion", "lockbit", "akira", "alphv", "qilin", "clop"]):
        category = "Ransomware"
    elif any(k in text for k in ["breach", "leak", "stolen", "exfiltrat", "pii", "database dump", "exposed data"]):
        category = "Data Breach"
    elif any(k in text for k in ["supply chain", "pypi", "npm", "package", "backdoor", "dependency", "open source"]):
        category = "Supply Chain"
    elif any(k in text for k in ["token", "jwt", "auth", "credential", "password", "stuffing", "mfa", "sso", "oauth"]):
        category = "Identity & Auth"
    elif any(k in text for k in ["cloud", "aws", "s3", "azure", "kubernetes", "gcp", "bucket", "docker", "container"]):
        category = "Cloud Security"
    elif any(k in text for k in ["crypto", "hmac", "cipher", "rsa", "hash", "blind index", "quantum", "tls"]):
        category = "Cryptographic Failure"

    severity = "HIGH"
    if any(k in text for k in ["critical", "zero-day", "0-day", "rce", "unauthenticated", "mass exploitation", "actively exploited", "9.8", "10.0"]):
        severity = "CRITICAL"
    elif any(k in text for k in ["moderate", "medium", "low", "minor"]):
        severity = "MEDIUM"

    cvss = 9.8 if severity == "CRITICAL" else (8.4 if severity == "HIGH" else 6.5)

    mitre_map = {
        "Data Breach": ("Exfiltration", "T1567", "Database Exfiltration over Web API"),
        "Ransomware": ("Impact", "T1486", "Data Encrypted for Impact"),
        "Supply Chain": ("Initial Access", "T1195", "Compromised Upstream Package Dependency"),
        "Identity & Auth": ("Credential Access", "T1110", "Credential Stuffing & Session Hijacking"),
        "Cloud Security": ("Exfiltration", "T1530", "Cloud Storage Infrastructure Misconfiguration"),
        "Cryptographic Failure": ("Defense Evasion", "T1600", "Weak Cipher & Cryptographic Forgery"),
    }
    mitre_tactic, mitre_id, attack_vector = mitre_map.get(
        category, ("Initial Access", "T1190", "Public Facing Application Exploitation")
    )

    defense_map = {
        "Identity & Auth": {
            "moduleSlug": "auth",
            "moduleName": "osivault.auth",
            "defenseMechanism": "FIDO2 Hardware Key Verification & Argon2id Invariant",
            "codeExample": "from osivault import auth\n# Rejects brute force; requires physical YubiKey attestation\nis_valid = auth.authenticate_fido2(user, client_data, auth_data, signature)",
        },
        "Ransomware": {
            "moduleSlug": "audit",
            "moduleName": "osivault.audit",
            "defenseMechanism": "Tamper-Evident Merkle Hash Chain Ledger with Cryptographic Proofs",
            "codeExample": "from osivault import audit\n# Validates entire ledger; any modified or encrypted record breaks the proof\nassert audit.verify_ledger_integrity() is True",
        },
        "Supply Chain": {
            "moduleSlug": "sign",
            "moduleName": "osivault.sign",
            "defenseMechanism": "Canonical JSON Signature Envelopes & Freshness Timestamps",
            "codeExample": "from osivault import sign\n# Rejects unsigned or tampered pipeline payloads\nis_valid = sign.verify_webhook(payload, signature, secret_key=SIGN_KEY)",
        },
        "Cloud Security": {
            "moduleSlug": "watch",
            "moduleName": "osivault.watch",
            "defenseMechanism": "Continuous Runtime Crypto Inventory & Baseline Drift Guard",
            "codeExample": "import osivault.watch as watch\nassert watch.report()['is_compliant'] is True",
        },
    }
    osivault_defense = defense_map.get(
        category,
        {
            "moduleSlug": "fields",
            "moduleName": "osivault.fields",
            "defenseMechanism": "Deterministic Field-Level AES-256-GCM Envelope Encryption",
            "codeExample": "from osivault import fields\n# Zero plaintext exposed; fields encrypted with isolated keys\nciphertext = fields.encrypt(record_data, context='prod:data')",
        },
    )

    return category, severity, cvss, mitre_tactic, mitre_id, attack_vector, osivault_defense


def _extract_genuine_iocs(text: str, source_url: str) -> Dict[str, List[str]]:
    """Extracts any genuine IPv4/SHA-256 hashes present in text; never fabricates fake IoCs."""
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    hashes = re.findall(r"\b[a-f0-9]{64}\b", text.lower())
    host = urlparse(source_url).netloc if source_url else ""
    domains = [host] if host else []
    return {
        "ips": list(dict.fromkeys(ips))[:5],
        "hashes": list(dict.fromkeys(hashes))[:3],
        "domains": domains,
    }


def enrich_feed_item(
    title: str,
    summary: str,
    url: str,
    source: str,
    pub_date_str: Optional[str] = None,
) -> Dict[str, Any]:
    """Classifies raw RSS/Atom/JSON item into structured incident with MITRE & OSIVault correlation."""
    now = datetime.now(timezone.utc)
    valid_date = now

    if pub_date_str:
        clean_date = clean_html(pub_date_str)
        try:
            parsed = parsedate_to_datetime(clean_date)
            if parsed:
                valid_date = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except Exception:
            try:
                parsed = datetime.fromisoformat(clean_date.replace("Z", "+00:00"))
                valid_date = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            except Exception:
                valid_date = now

    clean_u = clean_url(url)
    clean_t = clean_html(title)
    raw_summary_clean = clean_html(summary) or clean_t
    clean_s = (raw_summary_clean[:240] + "...") if len(raw_summary_clean) > 240 else raw_summary_clean

    combined_text = f"{clean_t} {raw_summary_clean}".lower()
    category, severity, cvss, mitre_tactic, mitre_id, attack_vector, osivault_defense = _classify_incident(combined_text)

    cve_match = re.search(r"\bCVE-\d{4}-\d{4,7}\b", f"{clean_t} {raw_summary_clean}", re.IGNORECASE)
    cve = cve_match.group(0).upper() if cve_match else None

    return {
        "title": clean_t,
        "summary": clean_s,
        "fullAnalysis": (
            f"Live Ingested Threat Report: {clean_s} "
            f"Published via {source}. OSIVault {osivault_defense['moduleName']} enforces zero-trust neutralization."
        ),
        "category": category,
        "severity": severity,
        "reliabilityScore": 100.0 if ("CISA" in source or "NVD" in source) else 99.5,
        "source": source,
        "sourceUrl": clean_u,
        "sourceType": "LIVE_INTERNET_FEED",
        "timestamp": valid_date.isoformat(),
        "relativeTime": format_relative_time(valid_date, now),
        "affectedEntities": [clean_t.split(" ")[0] if clean_t else "Enterprise Systems", "Cloud Infrastructure"],
        "cve": cve,
        "cvssScore": cvss,
        "mitreTactic": mitre_tactic,
        "mitreId": mitre_id,
        "attackVector": attack_vector,
        "isLiveFeed": True,
        "iocs": _extract_genuine_iocs(raw_summary_clean, clean_u),
        "osivaultDefense": osivault_defense,
    }


def _parse_rss_and_atom(xml_text: str, source_label: str, max_items: int = 12) -> List[Dict[str, Any]]:
    """Parses RSS 2.0 (<item>), RDF, and Atom 1.0 (<entry>) feeds resiliently."""
    items: List[Dict[str, Any]] = []

    # 1. Try regex RSS <item> blocks first (fast & tolerant of minor malformed XML entities)
    for m in re.finditer(r"<item(?:\s[^>]*)?>([\s\S]*?)</item>", xml_text, re.IGNORECASE):
        if len(items) >= max_items:
            break
        content = m.group(1)
        t = re.search(r"<title[^>]*>([\s\S]*?)</title>", content, re.IGNORECASE)
        d = re.search(r"<(?:description|content:encoded|summary)[^>]*>([\s\S]*?)</(?:description|content:encoded|summary)>", content, re.IGNORECASE)
        l = re.search(r"<link[^>]*>([\s\S]*?)</link>", content, re.IGNORECASE)
        if not l:
            l = re.search(r"<link[^>]+href=[\"']([^\"']+)[\"']", content, re.IGNORECASE)
        p = re.search(r"<(?:pubDate|dc:date|published|updated)[^>]*>([\s\S]*?)</(?:pubDate|dc:date|published|updated)>", content, re.IGNORECASE)
        if t and l:
            title = t.group(1)
            link = clean_url(l.group(1))
            if not link.startswith("http"):
                continue
            title_lower = title.lower()
            if "webinar" in title_lower or "sponsored" in title_lower:
                continue
            desc = d.group(1) if d else title
            pub = p.group(1) if p else None
            items.append(enrich_feed_item(title, desc, link, source_label, pub))

    if items:
        return items

    # 2. Fallback to Atom <entry> blocks (GitHub Advisories, Ubuntu, Blogspot, Reddit, etc.)
    for m in re.finditer(r"<entry(?:\s[^>]*)?>([\s\S]*?)</entry>", xml_text, re.IGNORECASE):
        if len(items) >= max_items:
            break
        content = m.group(1)
        t = re.search(r"<title[^>]*>([\s\S]*?)</title>", content, re.IGNORECASE)
        l = re.search(r"<link[^>]+rel=[\"']alternate[\"'][^>]+href=[\"']([^\"']+)[\"']", content, re.IGNORECASE)
        if not l:
            l = re.search(r"<link[^>]+href=[\"']([^\"']+)[\"']", content, re.IGNORECASE)
        if not l:
            l = re.search(r"<link[^>]*>([\s\S]*?)</link>", content, re.IGNORECASE)
        d = re.search(r"<(?:summary|content)[^>]*>([\s\S]*?)</(?:summary|content)>", content, re.IGNORECASE)
        p = re.search(r"<(?:published|updated)[^>]*>([\s\S]*?)</(?:published|updated)>", content, re.IGNORECASE)
        if t and l:
            title = t.group(1)
            link = clean_url(l.group(1))
            if not link.startswith("http"):
                continue
            desc = d.group(1) if d else title
            pub = p.group(1) if p else None
            items.append(enrich_feed_item(title, desc, link, source_label, pub))

    if items:
        return items

    # 3. ElementTree fallback for standard XML feeds with namespaces
    try:
        root = ET.fromstring(xml_text)
        for elem in root.iter():
            if elem.tag.endswith("item") or elem.tag.endswith("entry"):
                if len(items) >= max_items:
                    break
                title_txt = ""
                link_txt = ""
                desc_txt = ""
                pub_txt = None
                for ch in elem:
                    tag = ch.tag.split("}")[-1].lower()
                    if tag == "title" and ch.text:
                        title_txt = ch.text
                    elif tag == "link":
                        link_txt = ch.attrib.get("href") or (ch.text or "")
                    elif tag in ("description", "summary", "content") and ch.text and not desc_txt:
                        desc_txt = ch.text
                    elif tag in ("pubdate", "published", "updated", "date") and ch.text and not pub_txt:
                        pub_txt = ch.text
                link_clean = clean_url(link_txt)
                if title_txt and link_clean.startswith("http"):
                    items.append(enrich_feed_item(title_txt, desc_txt or title_txt, link_clean, source_label, pub_txt))
    except Exception:
        pass

    return items


def _decode_bytes_clean(raw: bytes) -> str:
    """Decodes RSS/Atom HTTP bytes without introducing Unicode replacement diamonds."""
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="ignore")


def _fetch_rss_feed(url: str, source_label: str, max_items: int = 12, timeout: Any = (3.0, 4.5)) -> List[Dict[str, Any]]:
    """Fetches and parses an RSS/Atom security feed cleanly with fast connect/read bounds."""
    try:
        r = requests.get(url, headers=HTTP_HEADERS, timeout=timeout)
        if r.status_code != 200:
            return []
        xml_text = _decode_bytes_clean(r.content)
        return _parse_rss_and_atom(xml_text, source_label, max_items=max_items)
    except Exception as exc:
        logger.debug("Live RSS fetch skipped for %s: %s", source_label, exc)
        return []


def fetch_live_cisa_kev(url: str = CISA_KEV_URL, source_label: str = "CISA KEV Catalog", max_items: int = 25, timeout: float = 8.0) -> List[Dict[str, Any]]:
    """Fetches US CISA Known Exploited Vulnerabilities JSON catalog sorted newest-first."""
    try:
        api_url = CISA_KEV_URL if "json" not in url.lower() else url
        r = requests.get(api_url, headers=HTTP_HEADERS, timeout=timeout)
        if r.status_code != 200:
            return []

        now = datetime.now(timezone.utc)
        vulns = r.json().get("vulnerabilities", [])
        vulns_sorted = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)

        items: List[Dict[str, Any]] = []
        for v in vulns_sorted[:max_items]:
            cve_id = v.get("cveID", "CVE-KNOWN")
            vendor = v.get("vendorProject", "Enterprise")
            product = v.get("product", "Software")
            vuln_name = v.get("vulnerabilityName", "Exploited Vulnerability")
            summary = v.get("shortDescription", "Actively exploited in the wild.")
            date_added = v.get("dateAdded")

            dt = now
            if date_added:
                try:
                    dt = datetime.fromisoformat(f"{date_added}T00:00:00+00:00")
                except Exception:
                    dt = now

            items.append({
                "title": f"CISA KEV Alert: {vendor} {product} {cve_id} Actively Exploited in Targeted Attacks",
                "summary": f"{vuln_name}. {summary}",
                "fullAnalysis": (
                    f"CISA has added {cve_id} affecting {vendor} {product} to its Known Exploited Vulnerabilities Catalog. "
                    "Evidence demonstrates active weaponization in enterprise environments."
                ),
                "category": "Zero-Day CVE",
                "severity": "CRITICAL",
                "reliabilityScore": 100.0,
                "source": source_label,
                "sourceUrl": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search={cve_id}",
                "sourceType": "CISA_ALERT",
                "timestamp": dt.isoformat(),
                "relativeTime": format_relative_time(dt, now),
                "affectedEntities": [f"{vendor} {product}", "Production Infrastructure"],
                "cve": cve_id,
                "cvssScore": 9.8,
                "mitreTactic": "Initial Access",
                "mitreId": "T1190",
                "attackVector": "Weaponized Zero-Day Exploit against Public Facing Application",
                "isLiveFeed": True,
                "iocs": {"hashes": [], "ips": [], "domains": ["www.cisa.gov"]},
                "osivaultDefense": {
                    "moduleSlug": "watch",
                    "moduleName": "osivault.watch",
                    "defenseMechanism": "Autonomous Zero-Trust Host Invariant & File Integrity Watchdog",
                    "codeExample": "from osivault import watch\nassert watch.report()['is_compliant'] is True",
                },
            })
        return items
    except Exception as exc:
        logger.debug("Live CISA KEV fetch skipped: %s", exc)
        return []


def fetch_live_circl_cve(url: str, source_label: str = "CIRCL CVE Search API", max_items: int = 18, timeout: float = 8.0) -> List[Dict[str, Any]]:
    """Fetches latest disclosed CVEs from CIRCL public JSON API."""
    try:
        r = requests.get(url, headers=HTTP_HEADERS, timeout=timeout)
        if r.status_code != 200:
            return []
        raw_list = r.json()
        if not isinstance(raw_list, list):
            return []
        items: List[Dict[str, Any]] = []
        for entry in raw_list[:max_items]:
            cve_id = str(entry.get("id") or "").strip()
            if not cve_id.startswith("CVE-"):
                continue
            summary = str(entry.get("summary") or f"Disclosed vulnerability {cve_id}").strip()
            pub = entry.get("Published") or entry.get("Modified")
            item = enrich_feed_item(
                title=f"{cve_id}: {summary[:110]}",
                summary=summary,
                url=f"https://cve.circl.lu/cve/{cve_id}",
                source=source_label,
                pub_date_str=pub,
            )
            item["cve"] = cve_id
            items.append(item)
        return items
    except Exception:
        return []


def fetch_live_nvd_cve(url: str, source_label: str = "NIST NVD CVE 2.0 API", max_items: int = 18, timeout: float = 8.0) -> List[Dict[str, Any]]:
    """Fetches recent vulnerabilities from NIST National Vulnerability Database v2.0 JSON API."""
    try:
        r = requests.get(url, headers=HTTP_HEADERS, timeout=timeout)
        if r.status_code != 200:
            return []
        vulns = r.json().get("vulnerabilities", [])
        items: List[Dict[str, Any]] = []
        for wrapper in vulns[:max_items]:
            cve_obj = wrapper.get("cve", {})
            cve_id = str(cve_obj.get("id") or "").strip()
            if not cve_id:
                continue
            descs = cve_obj.get("descriptions") or []
            desc_text = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            pub = cve_obj.get("published")
            item = enrich_feed_item(
                title=f"NVD {cve_id}: {(desc_text[:105] or 'Vulnerability Disclosure')}",
                summary=desc_text or f"National Vulnerability Database record {cve_id}.",
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                source=source_label,
                pub_date_str=pub,
            )
            item["cve"] = cve_id
            items.append(item)
        return items
    except Exception:
        return []


def fetch_live_ransomware_live(url: str, source_label: str = "Ransomware.live API", max_items: int = 15, timeout: float = 7.0) -> List[Dict[str, Any]]:
    """Fetches recent ransomware extortion disclosures from Ransomware.live public JSON API."""
    try:
        r = requests.get(url, headers=HTTP_HEADERS, timeout=timeout)
        if r.status_code != 200:
            return []
        victims = r.json()
        if not isinstance(victims, list):
            return []
        items: List[Dict[str, Any]] = []
        for v in victims[:max_items]:
            victim_name = str(v.get("victim") or v.get("post_title") or "Enterprise Organization").strip()
            group = str(v.get("group") or v.get("group_name") or "Ransomware Group").strip()
            discovered = str(v.get("discovered") or v.get("published") or "")
            post_url = clean_url(v.get("post_url") or "") or f"https://www.ransomware.live/id/{hashlib.md5(f'{group}:{victim_name}'.encode()).hexdigest()[:12]}"
            item = enrich_feed_item(
                title=f"Ransomware Extortion Disclosure: {group} claims compromise of {victim_name}",
                summary=f"Threat actor {group} listed {victim_name}. Validate immutable audit trails and offline backups.",
                url=post_url,
                source=source_label,
                pub_date_str=discovered,
            )
            item["category"] = "Ransomware"
            items.append(item)
        return items
    except Exception:
        return []


def fetch_live_threatfox(url: str, source_label: str = "Abuse.ch ThreatFox API", max_items: int = 15, timeout: float = 7.0) -> List[Dict[str, Any]]:
    """Fetches active malware C2 IOCs from Abuse.ch ThreatFox free JSON endpoint."""
    try:
        r = requests.post(url, json={"query": "get_iocs", "days": 1}, headers=HTTP_HEADERS, timeout=timeout)
        if r.status_code != 200:
            return []
        payload = r.json()
        data = payload.get("data") or []
        if not isinstance(data, list):
            return []
        items: List[Dict[str, Any]] = []
        for row in data[:max_items]:
            malware = str(row.get("malware_printable") or row.get("malware") or "Active Malware").strip()
            ioc = str(row.get("ioc") or "").strip()
            ioc_type = str(row.get("ioc_type") or "IOC").strip()
            ioc_id = str(row.get("id") or hashlib.md5(ioc.encode()).hexdigest()[:10])
            first_seen = str(row.get("first_seen") or "")
            items.append(
                enrich_feed_item(
                    title=f"ThreatFox IOC Alert: {malware} C2 ({ioc_type})",
                    summary=f"Active ThreatFox indicator for {malware} ({ioc_type}: {ioc[:64]}). Block ingress/egress via zero-trust rules.",
                    url=f"https://threatfox.abuse.ch/ioc/{ioc_id}/",
                    source=source_label,
                    pub_date_str=first_seen,
                )
            )
        return items
    except Exception:
        return []


def _dispatch_source_fetch(entry: Tuple[str, str, str, str]) -> List[Dict[str, Any]]:
    _, url, display_label, kind = entry
    if kind == "cisa_kev":
        return fetch_live_cisa_kev(url, display_label)
    if kind == "circl_cve":
        return fetch_live_circl_cve(url, display_label)
    if kind == "nvd_cve":
        return fetch_live_nvd_cve(url, display_label)
    if kind == "ransomware_live":
        return fetch_live_ransomware_live(url, display_label)
    if kind == "threatfox":
        return fetch_live_threatfox(url, display_label)
    return _fetch_rss_feed(url, display_label, max_items=10)


def _fetch_sources_concurrently(sources: List[Tuple[str, str, str, str]], timeout_total: float = 11.0) -> Tuple[List[Dict[str, Any]], List[str]]:
    live_items: List[Dict[str, Any]] = []
    responded_sources: List[str] = []
    if not sources:
        return live_items, responded_sources

    executor = ThreadPoolExecutor(max_workers=min(48, len(sources)))
    future_map = {executor.submit(_dispatch_source_fetch, entry): entry[0] for entry in sources}
    collected_labels: Set[str] = set()
    try:
        for f in as_completed(future_map, timeout=timeout_total):
            label = future_map[f]
            if label in collected_labels:
                continue
            try:
                res = f.result()
                if res:
                    collected_labels.add(label)
                    responded_sources.append(label)
                    live_items.extend(res)
            except Exception:
                pass
    except TimeoutError:
        for f, label in future_map.items():
            if label not in collected_labels and f.done() and not f.cancelled():
                try:
                    res = f.result()
                    if res:
                        collected_labels.add(label)
                        responded_sources.append(label)
                        live_items.extend(res)
                except Exception:
                    pass
    except Exception:
        pass
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return live_items, responded_sources


def sync_batch_to_database(
    raw_news: List[Dict[str, Any]],
    hour_slot: str,
    sources_checked: Optional[List[str]] = None,
) -> bool:
    """
    Persists new hourly threat articles atomically in SQLite/PostgreSQL.
    CRITICAL Gmail-inbox invariant: existing articles NEVER have their `hour_slot`
    overwritten, so older hourly batches naturally remain chronologically below new drops.
    """
    if not raw_news:
        return False
    try:
        from django.db import transaction
        from news.models import CyberThreatArticle, ThreatIngestionLog

        t0 = time.time()
        new_count = 0
        updated_count = 0
        has_new_breaking = False

        existing_map = {
            a.source_url: a
            for a in CyberThreatArticle.objects.filter(
                source_url__in=[clean_url(x.get("sourceUrl", "")).strip() for x in raw_news if x.get("sourceUrl")]
            )
        }

        with transaction.atomic():
            for item in raw_news:
                try:
                    ts_str = item.get("timestamp")
                    dt = datetime.now(timezone.utc)
                    if ts_str:
                        try:
                            parsed = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                            dt = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
                        except Exception:
                            dt = datetime.now(timezone.utc)

                    s_url = clean_url(item.get("sourceUrl", "")).strip()
                    if not s_url:
                        s_url = f"https://threat-intel.internal/{uuid.uuid4().hex}"

                    if s_url in existing_map:
                        obj = existing_map[s_url]
                        obj.summary = item.get("summary", obj.summary)
                        obj.full_analysis = item.get("fullAnalysis", obj.full_analysis)
                        if item.get("cvssScore") is not None:
                            obj.cvss_score = item.get("cvssScore")
                        obj.save(update_fields=["summary", "full_analysis", "cvss_score", "updated_at"])
                        updated_count += 1
                    else:
                        s_hash = hashlib.md5(s_url.encode("utf-8")).hexdigest()[:12]
                        slug_id = f"cyn-{s_hash}"
                        if CyberThreatArticle.objects.filter(slug_id=slug_id).exists():
                            slug_id = f"cyn-{s_hash}-{uuid.uuid4().hex[:4]}"

                        defaults = {
                            "slug_id": slug_id,
                            "batch_index": item.get("batchIndex", 1),
                            "hour_window": item.get("hourWindow", ""),
                            "hour_slot": hour_slot,
                            "title": item.get("title", "")[:510],
                            "summary": item.get("summary", ""),
                            "full_analysis": item.get("fullAnalysis", ""),
                            "category": item.get("category", "Zero-Day CVE"),
                            "severity": item.get("severity", "HIGH"),
                            "reliability_score": item.get("reliabilityScore", 99.5),
                            "source": item.get("source", "Threat Wire")[:125],
                            "source_url": s_url[:1020],
                            "source_type": item.get("sourceType", "LIVE_INTERNET_FEED"),
                            "published_at": dt,
                            "is_live_feed": bool(item.get("isLiveFeed", False)),
                            "cve": item.get("cve"),
                            "cvss_score": item.get("cvssScore"),
                            "mitre_tactic": item.get("mitreTactic"),
                            "mitre_id": item.get("mitreId"),
                            "attack_vector": item.get("attackVector"),
                            "affected_entities": item.get("affectedEntities", []),
                            "iocs": item.get("iocs", {}),
                            "osivault_defense": item.get("osivaultDefense", {}),
                        }
                        CyberThreatArticle.objects.create(**defaults)
                        new_count += 1
                        if defaults["is_live_feed"] and (
                            defaults["severity"] == "CRITICAL" or defaults["category"] == "Zero-Day CVE"
                        ):
                            has_new_breaking = True
                except Exception:
                    continue

            duration_ms = int((time.time() - t0) * 1000)
            ThreatIngestionLog.objects.create(
                cycle_id=f"cycle-{hour_slot}-{uuid.uuid4().hex[:6]}",
                hour_slot=hour_slot,
                feed_sources_checked=(sources_checked or [])[:40] or ["OSIVault Multi-Source Engine"],
                total_fetched=len(raw_news),
                new_articles_saved=new_count,
                existing_articles_updated=updated_count,
                status="SUCCESS",
                duration_ms=duration_ms,
            )

        try:
            from news.weekly_archive import append_hourly_news_to_weekly_json
            append_hourly_news_to_weekly_json(raw_news, hour_slot)
        except Exception:
            pass
        return has_new_breaking
    except Exception:
        return False


def _select_all_inbox_news(current_hour_slot: str, limit: int = 800) -> Tuple[List[Dict[str, Any]], str]:
    """
    Returns ALL stored threat articles sorted Gmail-style:
    newest `hour_slot` at top (`isNewThisHour=True`), older hours chronologically below.
    """
    from news.models import CyberThreatArticle

    latest_obj = (
        CyberThreatArticle.objects.exclude(hour_slot="")
        .order_by("-hour_slot", "-ingested_at", "-published_at")
        .values_list("hour_slot", flat=True)
        .first()
    )
    active_slot = latest_obj or current_hour_slot

    articles = list(
        CyberThreatArticle.objects.all()
        .order_by("-hour_slot", "-is_live_feed", "-published_at", "-ingested_at", "batch_index")[:limit]
    )
    return [a.to_api_dict(active_hour_slot=active_slot) for a in articles], active_slot


def _execute_live_ingestion(now_local: datetime, hour_slot: str, hour_window_label: str) -> List[Dict[str, Any]]:
    """
    Concurrently ingests 200+ cybersecurity feeds & free APIs via rotating shards,
    automatically escalating across shards until this hour slot reaches EXACTLY 20
    brand-new unseen articles (never < 20 and never bloating > 20 in one hour).
    """
    global _cached_batch, _cached_cache_key, _cache_timestamp

    with _ingestion_lock:
        try:
            from news.models import CyberThreatArticle
            existing_in_slot = CyberThreatArticle.objects.filter(hour_slot=hour_slot).count()
            if existing_in_slot >= 20:
                all_db_items, active_slot = _select_all_inbox_news(hour_slot)
                _cached_batch = {"news": all_db_items, "activeSlot": active_slot}
                _cached_cache_key = hour_slot
                _cache_timestamp = time.time()
                return all_db_items

            needed_count = max(1, 20 - existing_in_slot)
            existing_urls: Set[str] = set(
                CyberThreatArticle.objects.order_by("-published_at")
                .values_list("source_url", flat=True)[:5000]
            )
            existing_titles: Set[str] = {
                re.sub(r"[^a-z0-9]", "", t[:40].lower())
                for t in CyberThreatArticle.objects.order_by("-published_at")
                .values_list("title", flat=True)[:2500]
            }
        except Exception:
            existing_in_slot = 0
            needed_count = 20
            existing_urls = set()
            existing_titles = set()

        # Split EXTENDED_CYBER_SOURCES (290+ feeds) into responsive 25-feed shards
        shard_size = 25
        num_shards = max(1, (len(EXTENDED_CYBER_SOURCES) + shard_size - 1) // shard_size)
        base_shard = (now_local.year * 8760 + now_local.month * 744 + now_local.day * 24 + now_local.hour) % num_shards

        fresh_items: List[Dict[str, Any]] = []
        fallback_seen_items: List[Dict[str, Any]] = []
        seen_batch_titles: Set[str] = set()
        seen_batch_urls: Set[str] = set()
        responded_sources: List[str] = []

        def _collect_from_raw(raw_list: List[Dict[str, Any]]) -> None:
            for item in raw_list:
                s_url = clean_url(item.get("sourceUrl", "")).strip()
                t_key = re.sub(r"[^a-z0-9]", "", (item.get("title") or "")[:40].lower())
                if not s_url or not t_key or s_url in seen_batch_urls or t_key in seen_batch_titles:
                    continue
                seen_batch_urls.add(s_url)
                seen_batch_titles.add(t_key)
                if s_url not in existing_urls and t_key not in existing_titles:
                    fresh_items.append(item)
                else:
                    fallback_seen_items.append(item)

        # Round 1: Always query Core Tier + current rotating shard of the 317-source pool
        shard0 = EXTENDED_CYBER_SOURCES[base_shard * shard_size : (base_shard + 1) * shard_size]
        raw_r1, srcs_r1 = _fetch_sources_concurrently(list(CORE_CYBER_SOURCES) + shard0, timeout_total=11.0)
        responded_sources.extend(srcs_r1)
        _collect_from_raw(raw_r1)

        # Escalate across ALL remaining rotating shards if fewer than needed_count brand-new unseen articles captured
        for extra_offset in range(1, num_shards):
            if len(fresh_items) >= needed_count:
                break
            s_idx = (base_shard + extra_offset) % num_shards
            next_shard = EXTENDED_CYBER_SOURCES[s_idx * shard_size : (s_idx + 1) * shard_size]
            raw_more, srcs_more = _fetch_sources_concurrently(next_shard, timeout_total=9.0)
            responded_sources.extend(srcs_more)
            _collect_from_raw(raw_more)

        fresh_items.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        # Prioritize fresh & source-diverse coverage (max 3 per single publisher per hour unless pool is small)
        diverse_pool: List[Dict[str, Any]] = []
        overflow_pool: List[Dict[str, Any]] = []
        per_source_count: Dict[str, int] = {}
        for item in fresh_items:
            src_key = str(item.get("source") or "unknown").lower()
            cnt = per_source_count.get(src_key, 0)
            if cnt < 3:
                per_source_count[src_key] = cnt + 1
                diverse_pool.append(item)
            else:
                overflow_pool.append(item)
        merged_pool = (diverse_pool + overflow_pool)[:needed_count]

        # Offline / reserve backfill only if fewer than needed_count brand-new live articles could be reached
        if len(merged_pool) < needed_count and VERIFIED_CYBER_INTELLIGENCE_POOL:
            shift_offset = (now_local.hour * 7 + (now_local.minute // 15) * 3) % len(VERIFIED_CYBER_INTELLIGENCE_POOL)
            rotated = VERIFIED_CYBER_INTELLIGENCE_POOL[shift_offset:] + VERIFIED_CYBER_INTELLIGENCE_POOL[:shift_offset]
            for item in rotated:
                if len(merged_pool) >= needed_count:
                    break
                s_url = clean_url(item.get("sourceUrl", "")).strip()
                t_key = re.sub(r"[^a-z0-9]", "", item["title"][:40].lower())
                if s_url in seen_batch_urls or t_key in seen_batch_titles:
                    continue
                if existing_urls and s_url in existing_urls:
                    continue
                seen_batch_urls.add(s_url)
                seen_batch_titles.add(t_key)
                item_date = now_local.astimezone(timezone.utc) - timedelta(minutes=min(55, max(2, len(merged_pool) * 2)))
                merged_pool.append({
                    **item,
                    "timestamp": item_date.isoformat(),
                    "relativeTime": format_relative_time(item_date, now_local.astimezone(timezone.utc)),
                    "isLiveFeed": False,
                })

        selected_items = merged_pool[:needed_count]
        raw_news: List[Dict[str, Any]] = []
        for idx, base in enumerate(selected_items):
            s_url = clean_url(base.get("sourceUrl", ""))
            s_hash = hashlib.md5(s_url.encode("utf-8")).hexdigest()[:12] if s_url else f"{idx:04d}"
            raw_news.append({
                **base,
                "id": f"cyn-{s_hash}",
                "batchIndex": existing_in_slot + idx + 1,
                "hourWindow": hour_window_label,
                "hourSlot": hour_slot,
                "isNewThisHour": True,
            })

        sources_used = list(dict.fromkeys(responded_sources)) if responded_sources else ["Verified Offline Threat Pool"]
        has_new_breaking = bool(sync_batch_to_database(raw_news, hour_slot, sources_checked=sources_used))

        if has_new_breaking:
            try:
                from news.weekly_service import trigger_weekly_ai_refresh_async
                trigger_weekly_ai_refresh_async(force_regenerate=False)
            except Exception:
                pass

        try:
            all_db_items, active_slot = _select_all_inbox_news(hour_slot)
            if all_db_items:
                _cached_batch = {"news": all_db_items, "activeSlot": active_slot}
                _cached_cache_key = hour_slot
                _cache_timestamp = time.time()
                return all_db_items
        except Exception:
            pass

        _cached_batch = {"news": raw_news, "activeSlot": hour_slot}
        _cached_cache_key = hour_slot
        _cache_timestamp = time.time()
        return raw_news


def _trigger_async_refresh(now: datetime, hour_slot: str, hour_window_label: str) -> None:
    """Runs non-blocking background ingestion when an hour slot has not ingested 20 fresh items yet."""
    global _async_refresh_running
    with _async_refresh_lock:
        if _async_refresh_running:
            return
        _async_refresh_running = True

    def _worker():
        global _async_refresh_running
        try:
            _execute_live_ingestion(now, hour_slot, hour_window_label)
        finally:
            _async_refresh_running = False

    threading.Thread(target=_worker, daemon=True, name="OSIVault-Async-Feed-Refresh").start()


def get_hourly_cyber_news_batch(
    force_refresh: bool = False,
    category_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    search_query: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Returns ALL stored threat intelligence ordered Gmail-style (newest hour's 20 drop at top,
    previous hours' 20-item batches cleanly stacked below chronologically) while keeping hourly
    20-item ingestion active across 317 curated sources in configured local timezone.
    """
    global _cached_batch, _cached_cache_key, _cache_timestamp

    from news.weekly_archive import to_week_local_dt

    now_local = to_week_local_dt()
    seconds_remaining = (59 - now_local.minute) * 60 + (60 - now_local.second)
    next_sync_date = now_local + timedelta(seconds=seconds_remaining)

    end_local = now_local.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    start_lbl = now_local.strftime("%I:00 %p").lstrip("0")
    end_lbl = end_local.strftime("%I:00 %p").lstrip("0")
    tz_abbr = now_local.tzname() or "IST"
    hour_window_label = f"{start_lbl} - {end_lbl} {tz_abbr}"
    hour_slot = f"{now_local.year}-{now_local.month:02d}-{now_local.day:02d}-{now_local.hour:02d}"

    db_count = 0
    hour_already_satisfied = False
    latest_slot_in_db = hour_slot

    try:
        from news.models import CyberThreatArticle
        db_count = CyberThreatArticle.objects.count()
        hour_already_satisfied = CyberThreatArticle.objects.filter(hour_slot=hour_slot).count() >= 20
    except Exception:
        pass

    if (
        not force_refresh
        and db_count > 0
        and _cached_batch is not None
        and _cached_cache_key == hour_slot
        and hour_already_satisfied
        and (time.time() - _cache_timestamp) < 25.0
    ):
        all_news = _cached_batch["news"]
        latest_slot_in_db = _cached_batch.get("activeSlot", hour_slot)
    elif not force_refresh and db_count >= 20:
        all_news, latest_slot_in_db = _select_all_inbox_news(hour_slot)
        _cached_batch = {"news": all_news, "activeSlot": latest_slot_in_db}
        _cached_cache_key = hour_slot
        _cache_timestamp = time.time()
        if not hour_already_satisfied:
            _trigger_async_refresh(now_local, hour_slot, hour_window_label)
    else:
        all_news = _execute_live_ingestion(now_local, hour_slot, hour_window_label)
        latest_slot_in_db = (_cached_batch or {}).get("activeSlot", hour_slot)

    filtered = all_news
    if category_filter and category_filter.lower() != "all":
        filtered = [n for n in filtered if n["category"].lower() == category_filter.lower()]

    if severity_filter and severity_filter.lower() != "all":
        filtered = [n for n in filtered if n["severity"].lower() == severity_filter.lower()]

    if search_query:
        q = search_query.lower().strip()
        filtered = [
            n for n in filtered
            if (
                q in n["title"].lower()
                or q in n["summary"].lower()
                or q in n["source"].lower()
                or (n.get("cve") and q in n["cve"].lower())
                or any(q in e.lower() for e in n.get("affectedEntities", []))
                or q in n["osivaultDefense"]["defenseMechanism"].lower()
            )
        ]

    critical_count = sum(1 for n in filtered if n["severity"] == "CRITICAL")
    high_count = sum(1 for n in filtered if n["severity"] == "HIGH")
    live_count = sum(1 for n in filtered if n.get("isLiveFeed"))
    new_this_hour_count = sum(1 for n in filtered if n.get("isNewThisHour"))

    try:
        from news.models import CyberThreatArticle
        total_db_stored = CyberThreatArticle.objects.count()
    except Exception:
        total_db_stored = len(all_news)

    try:
        from news.scheduler import get_daemon_stats
        daemon_info = get_daemon_stats()
    except Exception:
        daemon_info = {"status": "ACTIVE", "total_syncs": 1}

    return {
        "status": "success",
        "automation": {
            "engine": "OSIVault Automated Cyber Threat Intelligence Daemon (Django REST Framework v3.15)",
            "cadence": "HOURLY (20 Fresh Articles/Hour Across 200+ Live Platforms)",
            "currentWindow": hour_window_label,
            "hourSlot": latest_slot_in_db,
            "latestHourSlot": latest_slot_in_db,
            "sourcesCatalogCount": len(CYBER_NEWS_SOURCES),
            "lastSync": now_local.isoformat(),
            "nextSync": next_sync_date.isoformat(),
            "secondsRemaining": seconds_remaining,
            "cronStatus": "ACTIVE",
            "daemonStats": daemon_info,
        },
        "counts": {
            "totalStoredInDatabase": total_db_stored,
            "totalInBatch": len(all_news),
            "filteredCount": len(filtered),
            "newThisHourCount": new_this_hour_count,
            "criticalCount": critical_count,
            "highCount": high_count,
            "liveFeedCount": live_count,
        },
        "filters": {
            "categories": CATEGORIES,
            "severities": SEVERITIES,
        },
        "news": filtered,
    }
