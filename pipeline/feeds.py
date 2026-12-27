"""Concurrent RSS/Atom, CISA CSAF OT, CISA KEV, and MITRE CVE fetcher with encrypted cache fallback."""

from __future__ import annotations

import csv
import email.utils
import html
import io
import json
import logging
import re
import threading
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import FALLBACK_WINDOW_HOURS, HTTP_TIMEOUT_SECONDS, SOURCES, USER_AGENT
from .crypto_store import EncryptedStateStore

logger = logging.getLogger("rassegna.feeds")

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CVSS_REGEX = re.compile(
    r"(?:CVSS(?:\s*v?\d(?:\.\d)?)?(?:\s*(?:base\s*)?score)?\s*(?:of|:|di|score)?\s*)"
    r"(\d{1,2}\.\d)\b",
    re.IGNORECASE,
)

ATOM_NS = "{http://www.w3.org/2005/Atom}"
CONTENT_NS = "{http://purl.org/rss/1.0/modules/content/}"
DC_NS = "{http://purl.org/dc/elements/1.1/}"

_CSAF_BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"
_KEV_LOCK = threading.Lock()
_KEV_BY_CVE: dict[str, dict[str, Any]] = {}


def _http_get(url: str, timeout: int = HTTP_TIMEOUT_SECONDS) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, application/rss+xml, application/xml, text/xml, text/html, */*",
            "Accept-Language": "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def clean_html(raw: str | None) -> str:
    if not raw:
        return ""
    text = html.unescape(raw)
    text = re.sub(r"<(script|style|noscript)[^>]*>.*?</\1>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"</?(p|br|div|li|h[1-6])[^>]*>", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\bThe post .*? appeared first on .*?\.?$", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\bL['’]articolo .*? proviene da .*?\.?$", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\bRead\s+(?:the\s+)?full\s+(?:story|article).*?$", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\bContinue reading\b.*?$", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def parse_datetime_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", raw)
    if m:
        return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), 12, 0, tzinfo=timezone.utc)
    return None


def _normalize_source_name(name: str) -> str:
    low = name.strip().lower()
    mapping = {
        "il sole 24 ore": "Il Sole 24 Ore",
        "il sole 24 ore radiocor": "Il Sole 24 Ore",
        "reuters": "Reuters",
        "ansa": "ANSA",
        "ansa.it": "ANSA",
        "ars technica": "Ars Technica",
        "the verge": "The Verge",
        "mit technology review": "MIT Technology Review",
        "securityweek": "SecurityWeek",
        "windows central": "Windows Central",
        "xbox wire": "Xbox Wire",
        "cisa": "CISA",
        "csirt italia": "CSIRT Italia",
        "dragos": "Dragos",
        "claroty": "Claroty",
        "industrial cyber": "Industrial Cyber",
        "cybersecurity360": "CyberSecurity360",
    }
    return mapping.get(low, name.strip())


def _split_gnews_title_and_source(title: str, explicit_source: str | None) -> tuple[str, str]:
    clean_t = clean_html(title)
    src = clean_html(explicit_source) if explicit_source else ""
    if " - " in clean_t:
        parts = clean_t.rsplit(" - ", 1)
        tail = parts[1].strip()
        if tail and (not src or tail.lower() in src.lower() or src.lower() in tail.lower() or len(tail) <= 42):
            clean_t = parts[0].strip()
            if not src:
                src = tail
    return clean_t, _normalize_source_name(src)


def _parse_rss_or_atom(source: dict[str, Any], raw_xml: bytes) -> list[dict[str, Any]]:
    root = ET.fromstring(raw_xml)
    entries = root.findall(".//item")
    is_atom = False
    if not entries:
        entries = root.findall(f".//{ATOM_NS}entry")
        is_atom = True

    is_gnews = source["type"] == "gnews"
    parsed: list[dict[str, Any]] = []

    for entry in entries[:65]:
        if is_atom:
            raw_title = entry.findtext(f"{ATOM_NS}title") or ""
            link = ""
            for link_el in entry.findall(f"{ATOM_NS}link"):
                rel = link_el.attrib.get("rel", "alternate")
                href = link_el.attrib.get("href", "")
                if rel == "alternate" and href:
                    link = href
                    break
                if not link and href:
                    link = href
            pub_raw = entry.findtext(f"{ATOM_NS}published") or entry.findtext(f"{ATOM_NS}updated") or ""
            raw_desc = entry.findtext(f"{ATOM_NS}summary") or entry.findtext(f"{ATOM_NS}content") or ""
            src_tag = None
        else:
            raw_title = entry.findtext("title") or ""
            link = (entry.findtext("link") or "").strip()
            pub_raw = entry.findtext("pubDate") or entry.findtext(f"{DC_NS}date") or entry.findtext("updated") or ""
            desc_short = entry.findtext("description") or ""
            content_full = entry.findtext(f"{CONTENT_NS}encoded") or ""
            raw_desc = content_full if len(content_full) > len(desc_short) + 40 else desc_short
            src_tag = entry.findtext("source")

        dt = parse_datetime_utc(pub_raw)
        if not dt or not link:
            continue

        if is_gnews:
            title, publisher = _split_gnews_title_and_source(raw_title, src_tag)
            source_name = publisher or source["name"]
            desc = ""
        else:
            title = clean_html(raw_title)
            source_name = _normalize_source_name(source["name"])
            desc = clean_html(raw_desc)
            if desc.lower().strip(". ") == title.lower().strip(". "):
                desc = ""

        if not title:
            continue
        if len(desc) > 1500:
            desc = desc[:1500].rsplit(" ", 1)[0] + "..."

        parsed.append(
            {
                "source_id": source["id"],
                "category": source["category"],
                "source_name": source_name,
                "source_priority": source.get("priority", 80),
                "lang": source.get("lang", "en"),
                "topic_filter": source.get("topic_filter"),
                "is_gnews": is_gnews,
                "title": title,
                "description": desc,
                "url": link,
                "published_at": dt.isoformat(),
                "ot": None,
            }
        )
    return parsed


def _extract_csaf_products(branches: list[dict[str, Any]], vendors: list[str], products: list[str]) -> None:
    for br in branches:
        cat = (br.get("category") or "").lower()
        name = (br.get("name") or "").strip()
        if cat == "vendor" and name and name not in vendors:
            vendors.append(name)
        elif cat in ("product_name", "product_family") and name and name not in products:
            products.append(name)
        if isinstance(br.get("branches"), list):
            _extract_csaf_products(br["branches"], vendors, products)


def _cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _fetch_cisa_csaf(source: dict[str, Any]) -> list[dict[str, Any]]:
    raw_csv = _http_get(source["url"]).decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(raw_csv))
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=FALLBACK_WINDOW_HOURS + 6)

    recent_paths: list[tuple[str, datetime]] = []
    for row in reader:
        if len(row) < 2:
            continue
        rel_path, ts_str = row[0].strip(), row[1].strip()
        dt = parse_datetime_utc(ts_str)
        if not dt:
            continue
        if dt >= cutoff:
            recent_paths.append((rel_path, dt))
        if dt < now - timedelta(days=10) or len(recent_paths) >= 12:
            break

    items: list[dict[str, Any]] = []
    for rel_path, csv_dt in recent_paths:
        try:
            doc = json.loads(_http_get(_CSAF_BASE + rel_path, timeout=10))
        except Exception as exc:
            logger.warning("Failed fetching CSAF %s: %s", rel_path, exc)
            continue

        document = doc.get("document") or {}
        tracking = document.get("tracking") or {}
        advisory_id = (tracking.get("id") or "").strip()
        title = (document.get("title") or advisory_id).strip()
        release_dt = parse_datetime_utc(tracking.get("current_release_date")) or csv_dt

        url = ""
        for ref in document.get("references") or []:
            u = (ref.get("url") or "").strip()
            if "cisa.gov/news-events/ics-advisories" in u or "cisa.gov/news-events/ics-medical-advisories" in u:
                url = u
                break
        if not url and advisory_id:
            slug = advisory_id.lower()
            prefix = "ics-medical-advisories" if slug.startswith("icsma-") else "ics-advisories"
            url = f"https://www.cisa.gov/news-events/{prefix}/{slug}"

        summary_parts = [
            clean_html(n.get("text"))
            for n in (document.get("notes") or [])
            if (n.get("category") or "").lower() in ("summary", "general") and n.get("text")
        ]
        summary = " ".join(summary_parts)[:1200]

        vendors: list[str] = []
        products: list[str] = []
        _extract_csaf_products((doc.get("product_tree") or {}).get("branches") or [], vendors, products)

        cves: list[str] = []
        best_score: float | None = None
        best_severity: str | None = None
        mitigations: list[str] = []

        for vuln in doc.get("vulnerabilities") or []:
            cve = (vuln.get("cve") or "").strip().upper()
            if cve and cve not in cves:
                cves.append(cve)
            for sc in vuln.get("scores") or []:
                for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
                    block = sc.get(key)
                    if isinstance(block, dict) and block.get("baseScore") is not None:
                        val = float(block["baseScore"])
                        if best_score is None or val > best_score:
                            best_score = val
                            best_severity = (block.get("baseSeverity") or _cvss_to_severity(val)).upper()
            for rem in vuln.get("remediations") or []:
                det = clean_html(rem.get("details"))
                if det and det not in mitigations:
                    mitigations.append(det)

        full_title = f"CISA ICS Advisory ({advisory_id}): {title}" if advisory_id and advisory_id not in title else title
        items.append(
            {
                "source_id": source["id"],
                "category": source["category"],
                "source_name": "CISA ICS Advisories",
                "source_priority": source.get("priority", 120),
                "lang": "en",
                "topic_filter": None,
                "is_gnews": False,
                "title": full_title,
                "description": summary,
                "url": url,
                "published_at": release_dt.isoformat(),
                "ot": {
                    "advisory_id": advisory_id or None,
                    "vendors": vendors[:4],
                    "products": products[:6],
                    "cves": cves[:8],
                    "cvss_score": best_score,
                    "cvss_severity": best_severity,
                    "mitigations": " ".join(mitigations[:2])[:600] if mitigations else None,
                    "kev": False,
                },
            }
        )
    return items


def _fetch_cisa_kev(source: dict[str, Any]) -> list[dict[str, Any]]:
    data = json.loads(_http_get(source["url"], timeout=14))
    vulns = data.get("vulnerabilities") or []
    kev_map = {(v.get("cveID") or "").strip().upper(): v for v in vulns if v.get("cveID")}
    with _KEV_LOCK:
        _KEV_BY_CVE.clear()
        _KEV_BY_CVE.update(kev_map)

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=FALLBACK_WINDOW_HOURS + 18)

    items: list[dict[str, Any]] = []
    for v in vulns:
        dt = parse_datetime_utc(v.get("dateAdded"))
        if not dt or dt < cutoff:
            continue
        cve = (v.get("cveID") or "").strip().upper()
        if not cve:
            continue
        vendor = (v.get("vendorProject") or "").strip()
        product = (v.get("product") or "").strip()
        vuln_name = (v.get("vulnerabilityName") or "").strip()
        short_desc = clean_html(v.get("shortDescription"))
        action = clean_html(v.get("requiredAction"))
        title = f"CISA KEV — {vendor} {product}: {vuln_name}" if vuln_name else f"CISA KEV — {vendor} {product} ({cve})"
        items.append(
            {
                "source_id": source["id"],
                "category": source["category"],
                "source_name": "CISA KEV",
                "source_priority": source.get("priority", 112),
                "lang": "en",
                "topic_filter": None,
                "is_gnews": False,
                "title": title,
                "description": short_desc,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "published_at": dt.isoformat(),
                "ot": {
                    "advisory_id": None,
                    "vendors": [vendor] if vendor else [],
                    "products": [product] if product else [],
                    "cves": [cve],
                    "cvss_score": None,
                    "cvss_severity": None,
                    "mitigations": action or None,
                    "kev": True,
                },
            }
        )
    return items


def fetch_cve_metadata(cve_id: str, store: EncryptedStateStore) -> dict[str, Any] | None:
    cve_norm = cve_id.strip().upper()
    if not CVE_REGEX.fullmatch(cve_norm):
        return None
    cached = store.get_cached_cve(cve_norm)
    if cached is not None:
        return cached
    try:
        raw = _http_get(f"https://cveawg.mitre.org/api/cve/{urllib.parse.quote(cve_norm)}", timeout=8)
        data = json.loads(raw)
    except Exception:
        return None

    cna = (data.get("containers") or {}).get("cna") or {}
    adp_list = (data.get("containers") or {}).get("adp") or []

    vendors: list[str] = []
    products: list[str] = []
    for aff in cna.get("affected") or []:
        v = (aff.get("vendor") or "").strip()
        p = (aff.get("product") or "").strip()
        if v and v.lower() not in ("n/a", "unknown") and v not in vendors:
            vendors.append(v)
        if p and p.lower() not in ("n/a", "unknown") and p not in products:
            products.append(p)

    best_score: float | None = None
    best_severity: str | None = None
    metric_blocks = list(cna.get("metrics") or [])
    for adp in adp_list:
        metric_blocks.extend(adp.get("metrics") or [])

    for metric in metric_blocks:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            m = metric.get(key)
            if isinstance(m, dict) and m.get("baseScore") is not None:
                val = float(m["baseScore"])
                if best_score is None or val > best_score:
                    best_score = val
                    best_severity = (m.get("baseSeverity") or _cvss_to_severity(val)).upper()

    solutions = [clean_html(s.get("value")) for s in (cna.get("solutions") or []) if s.get("value")]
    workarounds = [clean_html(w.get("value")) for w in (cna.get("workarounds") or []) if w.get("value")]
    mitigation_parts = [x for x in (solutions + workarounds) if x]

    payload = {
        "cve_id": cve_norm,
        "vendors": vendors[:4],
        "products": products[:5],
        "cvss_score": best_score,
        "cvss_severity": best_severity,
        "mitigations": " ".join(mitigation_parts[:2])[:500] if mitigation_parts else None,
    }
    store.save_cached_cve(cve_norm, payload)
    return payload


def enrich_direct_article_page(item: dict[str, Any]) -> None:
    if item.get("is_gnews"):
        return
    url = item.get("url", "")
    if not url.startswith("http") or "nvd.nist.gov/vuln/detail/" in url or "cisa.gov/news-events/ics" in url:
        return

    needs_text = len(item.get("description", "")) < 220
    needs_ot_cves = item.get("category") == "ot_ics" and not ((item.get("ot") or {}).get("cves"))
    if not needs_text and not needs_ot_cves:
        return

    try:
        raw_html = _http_get(url, timeout=6).decode("utf-8", errors="ignore")
    except Exception:
        return

    if needs_ot_cves:
        found_cves = sorted({m.upper() for m in CVE_REGEX.findall(raw_html)})
        if found_cves:
            ot = dict(item.get("ot") or {})
            ot["cves"] = found_cves[:6]
            item["ot"] = ot

    if needs_text:
        og_match = re.search(
            r'<meta[^>]+(?:property|name)=["\'](?:og:description|description)["\'][^>]+content=["\']([^"\']{60,450})["\']',
            raw_html,
            re.IGNORECASE,
        )
        lead_parts: list[str] = []
        if og_match:
            og_text = clean_html(og_match.group(1))
            if og_text and og_text.lower().strip(". ") != item["title"].lower().strip(". "):
                lead_parts.append(og_text)

        body_clean = re.sub(
            r"<(script|style|nav|header|footer|aside|form)[^>]*>.*?</\1>",
            " ",
            raw_html,
            flags=re.IGNORECASE | re.DOTALL,
        )
        boilerplate = re.compile(
            r"(\bcookie\b|\bsubscribe\b|\bnewsletter\b|\bsign up\b|\bprivacy policy\b|"
            r"\bciso forum\b|\bvirtual roundtable\b|\ball rights reserved\b|\briproduzione riservata\b|"
            r"\babbonati\b|\babbonamento\b|\baccedi\b|puoi leggere tutti|contenuti ogni \d+ giorni|"
            r"per maggiori informazioni sui servizi di ansa|ansa\.it|€\s*\d+[,.]\d+|senza pubblicità)",
            re.IGNORECASE,
        )
        for m in re.finditer(r"<p[^>]*>(.*?)</p>", body_clean, re.IGNORECASE | re.DOTALL):
            txt = clean_html(m.group(1))
            if len(txt) < 65 or len(txt) > 520 or boilerplate.search(txt):
                continue
            if any(txt[:45].lower() in existing.lower() for existing in lead_parts):
                continue
            lead_parts.append(txt)
            if len(" ".join(lead_parts)) >= 420 or len(lead_parts) >= 3:
                break

        if lead_parts:
            existing = item.get("description", "").strip()
            if existing and existing[-1] not in ".!?":
                existing += "."
            combined = f"{existing} {' '.join(lead_parts)}".strip() if existing else " ".join(lead_parts)
            if existing and lead_parts[0].lower().startswith(existing[:45].lower()):
                combined = " ".join(lead_parts)
            item["description"] = combined[:1200]


def extract_and_enrich_ot(item: dict[str, Any], store: EncryptedStateStore) -> dict[str, Any] | None:
    if item.get("category") != "ot_ics":
        return None

    existing = item.get("ot") or {}
    combined_text = f"{item.get('title', '')} {item.get('description', '')}"

    cves = list(existing.get("cves") or [])
    for found in CVE_REGEX.findall(combined_text):
        u = found.upper()
        if u not in cves:
            cves.append(u)

    vendors = list(existing.get("vendors") or [])
    products = list(existing.get("products") or [])
    cvss_score = existing.get("cvss_score")
    cvss_severity = existing.get("cvss_severity")
    mitigations = existing.get("mitigations")
    kev = bool(existing.get("kev"))
    advisory_id = existing.get("advisory_id")

    if cvss_score is None:
        m = CVSS_REGEX.search(combined_text)
        if m:
            try:
                val = float(m.group(1))
                if 0.0 <= val <= 10.0:
                    cvss_score = val
                    cvss_severity = _cvss_to_severity(val)
            except ValueError:
                pass

    with _KEV_LOCK:
        for cve in cves:
            kev_entry = _KEV_BY_CVE.get(cve)
            if kev_entry:
                kev = True
                vp = (kev_entry.get("vendorProject") or "").strip()
                pr = (kev_entry.get("product") or "").strip()
                act = clean_html(kev_entry.get("requiredAction"))
                if vp and vp not in vendors:
                    vendors.append(vp)
                if pr and pr not in products:
                    products.append(pr)
                if act and not mitigations:
                    mitigations = act

    for cve in cves[:4]:
        meta = fetch_cve_metadata(cve, store)
        if not meta:
            continue
        for v in meta.get("vendors") or []:
            if v not in vendors:
                vendors.append(v)
        for p in meta.get("products") or []:
            if p not in products:
                products.append(p)
        if meta.get("cvss_score") is not None:
            if cvss_score is None or float(meta["cvss_score"]) > float(cvss_score):
                cvss_score = float(meta["cvss_score"])
                cvss_severity = meta.get("cvss_severity") or _cvss_to_severity(cvss_score)
        if not mitigations and meta.get("mitigations"):
            mitigations = meta["mitigations"]

    if not vendors:
        known_ot_vendors = [
            "Siemens", "Rockwell Automation", "Schneider Electric", "Mitsubishi Electric",
            "Honeywell", "ABB", "GE Vernova", "Emerson", "Yokogawa", "Omron", "Moxa",
            "Advantech", "Phoenix Contact", "WAGO", "B&R", "Delta Electronics",
            "Hitachi Energy", "Johnson Controls", "Xona", "Quantum", "Six Apart",
            "GL.iNet", "Fortinet", "Ivanti", "Cisco", "Palo Alto Networks", "F5", "ScyllaDB",
        ]
        low_text = combined_text.lower()
        for kv in known_ot_vendors:
            if re.search(rf"\b{re.escape(kv.lower())}\b", low_text):
                vendors.append(kv)

    if not mitigations:
        for sent in re.split(r"(?<=[.!?])\s+", f"{item.get('description', '')} {item.get('title', '')}"):
            if re.search(
                r"\b(patch|update to|upgrade to|mitigat|workaround|firmware|aggiornare|aggiornamento alla versione|mitigazion|disabilitare)\b",
                sent,
                re.IGNORECASE,
            ):
                mitigations = sent.strip()[:360]
                break

    if not any([advisory_id, vendors, products, cves, cvss_score is not None, mitigations, kev]):
        return None

    return {
        "advisory_id": advisory_id,
        "vendors": vendors[:4],
        "products": products[:5],
        "cves": cves[:6],
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "mitigations": mitigations,
        "kev": kev,
    }


def _fetch_single_source(
    source: dict[str, Any], store: EncryptedStateStore
) -> tuple[str, list[dict[str, Any]], bool]:
    sid = source["id"]
    try:
        stype = source["type"]
        if stype == "cisa_csaf":
            items = _fetch_cisa_csaf(source)
        elif stype == "cisa_kev":
            items = _fetch_cisa_kev(source)
        else:
            raw = _http_get(source["url"])
            items = _parse_rss_or_atom(source, raw)

        store.save_source_success(sid, source["category"], source["name"], items)
        return sid, items, False
    except Exception as exc:
        logger.warning("Source %s (%s) failed: %s", sid, source["name"], exc)
        fallback_items = store.record_source_failure(sid, source["category"], source["name"], str(exc))
        for item in fallback_items:
            item["from_cache_fallback"] = True
        return sid, fallback_items, True


def fetch_all_sources(store: EncryptedStateStore) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    all_items: list[dict[str, Any]] = []
    ok_count = 0
    fallback_count = 0
    failed_sources: list[str] = []

    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {pool.submit(_fetch_single_source, src, store): src for src in SOURCES}
        for fut in as_completed(futures):
            src = futures[fut]
            try:
                _, items, used_fallback = fut.result()
                all_items.extend(items)
                if used_fallback:
                    fallback_count += 1
                    failed_sources.append(src["name"])
                else:
                    ok_count += 1
            except Exception as exc:
                logger.error("Unexpected error for source %s: %s", src["id"], exc)
                fallback_count += 1
                failed_sources.append(src["name"])

    stats = {
        "total_sources": len(SOURCES),
        "ok_sources": ok_count,
        "fallback_sources": fallback_count,
        "failed_source_names": sorted(set(failed_sources)),
    }
    return all_items, stats
