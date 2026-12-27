"""Concurrent RSS/Atom, CISA CSAF OT, CISA KEV, MITRE CVE fetcher + deep article paragraph extraction."""

from __future__ import annotations

import csv
import email.utils
import html
import io
import json
import logging
import re
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import FALLBACK_WINDOW_HOURS, HTTP_TIMEOUT_SECONDS, OT_FALLBACK_WINDOW_HOURS, SOURCES, USER_AGENT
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
_RUN_HTTP_LOCK = threading.Lock()
_RUN_HTTP_CACHE: dict[str, bytes] = {}

_BOILERPLATE_RE = re.compile(
    r"(\bcookie\b|\bsubscribe\b|\bnewsletter\b|\bsign up\b|\bprivacy policy\b|\bterms of service\b|"
    r"\bciso forum\b|\bvirtual roundtable\b|\ball rights reserved\b|\briproduzione riservata\b|"
    r"\babbonati\b|\babbonamento\b|\baccedi\b|puoi leggere tutti|contenuti ogni \d+ giorni|"
    r"per maggiori informazioni sui servizi di ansa|tutti i contenuti di ansa\.it|consentless|profilazione e tracciamento|"
    r"condizioni generali di servizio|scegli il piano di|€\s*\d+[,.]\d+|senza pubblicità|"
    r"\bfollow us on\b|\bshare this article\b|\bcomments?\s*section\b|\baffiliate link\b|"
    r"\bwe may earn a commission\b|\bread more:\b|\brelated:\b|\bmost popular\b|\badvertisement\b|"
    r"questo sito utilizza|informativa sulla privacy|iscriviti alla newsletter|copyright ©)",
    re.IGNORECASE,
)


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


def _http_get_cached(url: str, timeout: int = HTTP_TIMEOUT_SECONDS) -> bytes:
    with _RUN_HTTP_LOCK:
        cached = _RUN_HTTP_CACHE.get(url)
    if cached is not None:
        return cached
    data = _http_get(url, timeout=timeout)
    with _RUN_HTTP_LOCK:
        _RUN_HTTP_CACHE[url] = data
    return data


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
    text = re.sub(r"\s*\[\s*(?:\.\.\.|…)\s*\]\s*$", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


from html.parser import HTMLParser


class _ParagraphHTMLParser(HTMLParser):
    """HTML5-compliant <p> extractor that handles optional unclosed </p> tags and skips ads/nav/related blocks."""

    _SKIP_TAGS = {"script", "style", "noscript", "nav", "header", "footer", "aside", "form", "figure", "figcaption", "svg", "iframe", "button"}
    _SKIP_CLASS_RE = re.compile(
        r"\b(ad|ads|advert|zox-post-ad|related|sidebar|newsletter|subscribe|cookie|consent|modal|comments?|social|share|author-bio|trending|widget|promo)\b",
        re.IGNORECASE,
    )
    _BLOCK_CLOSE_P = {"p", "div", "section", "article", "main", "aside", "footer", "header", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "table"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.paragraphs: list[tuple[str, int]] = []  # (text, link_char_count)
        self._skip_stack: list[str] = []
        self._in_p = False
        self._in_a = False
        self._buf: list[str] = []
        self._link_chars = 0

    def _flush_p(self) -> None:
        if not self._in_p:
            return
        raw = "".join(self._buf)
        txt = re.sub(r"\s+", " ", raw).strip()
        if txt:
            self.paragraphs.append((txt, self._link_chars))
        self._in_p = False
        self._in_a = False
        self._buf = []
        self._link_chars = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = dict(attrs)
        cls_id = f"{attr_map.get('class') or ''} {attr_map.get('id') or ''}"

        if self._skip_stack:
            if t in self._SKIP_TAGS or t in ("div", "section", "ul", "ol"):
                self._skip_stack.append(t)
            return

        if t in self._SKIP_TAGS or (t in ("div", "section", "ul", "ol") and self._SKIP_CLASS_RE.search(cls_id)):
            self._flush_p()
            self._skip_stack.append(t)
            return

        if self._in_p and t in self._BLOCK_CLOSE_P:
            self._flush_p()

        if t == "p":
            self._in_p = True
            self._in_a = False
            self._buf = []
            self._link_chars = 0
        elif self._in_p and t == "a":
            self._in_a = True
        elif self._in_p and t == "br":
            self._buf.append(" ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_stack:
            if t in self._skip_stack:
                while self._skip_stack:
                    popped = self._skip_stack.pop()
                    if popped == t:
                        break
            return
        if t == "a":
            self._in_a = False
        elif t == "p":
            self._flush_p()
        elif self._in_p and t in ("div", "section", "article", "main"):
            self._flush_p()

    def handle_data(self, data: str) -> None:
        if self._skip_stack or not self._in_p:
            return
        self._buf.append(data)
        if self._in_a:
            self._link_chars += len(data.strip())

    def close(self) -> None:
        self._flush_p()
        super().close()


def _extract_paras_from_fragment(fragment: str, max_paragraphs: int, max_total_chars: int) -> list[str]:
    parser = _ParagraphHTMLParser()
    try:
        parser.feed(fragment)
        parser.close()
    except Exception:
        return []

    paras: list[str] = []
    seen_prefixes: set[str] = set()
    total_chars = 0

    for raw_txt, link_chars in parser.paragraphs:
        txt = clean_html(raw_txt)
        if len(txt) < 55 or len(txt) > 950:
            continue
        if _BOILERPLATE_RE.search(txt):
            continue
        if txt.count("|") >= 3 or txt.startswith(("Image:", "Photo:", "Credit:", "Illustration:", "Meteo ")):
            continue
        if len(txt.split()) < 10:
            continue
        if link_chars > len(txt) * 0.65:
            continue
        pref = txt[:55].lower()
        if pref in seen_prefixes:
            continue
        seen_prefixes.add(pref)
        paras.append(txt)
        total_chars += len(txt)
        if len(paras) >= max_paragraphs or total_chars >= max_total_chars:
            break
    return paras


def extract_paragraphs_from_html(
    raw_html: str | None,
    max_paragraphs: int = 12,
    max_total_chars: int = 4200,
    title_hint: str | None = None,
) -> list[str]:
    """Extract clean, ordered article paragraphs from RSS content or full HTML."""
    if not raw_html:
        return []
    unescaped = html.unescape(raw_html)

    candidates: list[str] = []
    # 1. Explicit ANSA/news rich-text start marker.
    ansa_pos = re.search(r'class="[^"]*(?:post-single-text|news-txt)[^"]*"', unescaped, re.IGNORECASE)
    if ansa_pos:
        candidates.append(unescaped[ansa_pos.start() : ansa_pos.start() + 18000])

    # 2. Explicit WordPress / SecurityWeek / The Hacker News single-post body container (stops before infinite-scroll/sidebar).
    wp_pos = re.search(
        r'(?:class|id)=["\'][^"\']*(?:zox-post-body\b|entry-content\b|article-content\b|post-content\b|articlebody\b)[^"\']*["\']',
        unescaped,
        re.IGNORECASE,
    )
    if wp_pos:
        slice_txt = unescaped[wp_pos.start() : wp_pos.start() + 18000]
        # Stop before related/author/comments markers if present inside the slice.
        stop_m = re.search(
            r'(?:class|id)=["\'][^"\']*(?:zox-post-tags|zox-author-box|zox-related|related-posts|post-tags|comments-area|stophere|note-b)[^"\']*["\']',
            slice_txt,
            re.IGNORECASE,
        )
        if stop_m and stop_m.start() > 250:
            slice_txt = slice_txt[: stop_m.start()]
        candidates.append(slice_txt)

    # 3. <article> block matching title_hint (or first substantial <article>).
    article_blocks = re.findall(r"<article\b[^>]*>(.*?)</article>", unescaped, flags=re.IGNORECASE | re.DOTALL)
    if article_blocks:
        matched_article = None
        if title_hint:
            hint_tokens = [w for w in re.findall(r"[a-zA-Z0-9À-ÿ]{4,}", title_hint.lower())][:5]
            for blk in article_blocks:
                if len(blk) < 500:
                    continue
                low_blk = blk[:1500].lower()
                if hint_tokens and sum(1 for t in hint_tokens if t in low_blk) >= min(2, len(hint_tokens)):
                    matched_article = blk
                    break
        if matched_article:
            candidates.append(matched_article)
        else:
            first_substantial = next((b for b in article_blocks if len(b) > 700), None)
            if first_substantial:
                candidates.append(first_substantial)

    # 4. Largest <main> block.
    main_blocks = re.findall(r"<main\b[^>]*>(.*?)</main>", unescaped, flags=re.IGNORECASE | re.DOTALL)
    if main_blocks:
        longest_main = max(main_blocks, key=len)
        if len(longest_main) > 500:
            candidates.append(longest_main)

    # 5. Full document fallback.
    candidates.append(unescaped)

    best: list[str] = []
    for frag in candidates:
        paras = _extract_paras_from_fragment(frag, max_paragraphs, max_total_chars)
        if len(paras) >= 3:
            return paras
        if len(paras) > len(best):
            best = paras
    return best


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
        "the hacker news": "The Hacker News",
        "bleepingcomputer": "BleepingComputer",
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
            summary_raw = entry.findtext(f"{ATOM_NS}summary") or ""
            content_raw = entry.findtext(f"{ATOM_NS}content") or ""
            raw_desc = content_raw if len(content_raw) > len(summary_raw) + 40 else summary_raw
            author_el = entry.find(f"{ATOM_NS}author/{ATOM_NS}name")
            author = clean_html(author_el.text) if author_el is not None and author_el.text else None
            src_tag = None
        else:
            raw_title = entry.findtext("title") or ""
            link = (entry.findtext("link") or "").strip()
            pub_raw = entry.findtext("pubDate") or entry.findtext(f"{DC_NS}date") or entry.findtext("updated") or ""
            desc_short = entry.findtext("description") or ""
            content_full = entry.findtext(f"{CONTENT_NS}encoded") or ""
            raw_desc = content_full if len(content_full) > len(desc_short) + 40 else desc_short
            author = clean_html(entry.findtext(f"{DC_NS}creator") or entry.findtext("author")) or None
            src_tag = entry.findtext("source")

        dt = parse_datetime_utc(pub_raw)
        if not dt or not link:
            continue

        if is_gnews:
            title, publisher = _split_gnews_title_and_source(raw_title, src_tag)
            source_name = publisher or source["name"]
            desc = ""
            paragraphs: list[str] = []
            author = None
        else:
            title = clean_html(raw_title)
            source_name = _normalize_source_name(source["name"])
            paragraphs = extract_paragraphs_from_html(raw_desc, max_paragraphs=10, max_total_chars=3800)
            desc = clean_html(raw_desc)
            if desc.lower().strip(". ") == title.lower().strip(". "):
                desc = ""
            if not paragraphs and desc and len(desc) >= 48:
                paragraphs = [desc]

        if not title:
            continue
        if len(desc) > 2200:
            desc = desc[:2200].rsplit(" ", 1)[0]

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
                "author": author if (author and len(author) <= 80 and "@" not in author) else None,
                "description": desc,
                "paragraphs": paragraphs[:10],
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


def _parse_csaf_document(
    doc: dict[str, Any],
    source: dict[str, Any],
    fallback_dt: datetime,
    fallback_url: str,
) -> dict[str, Any]:
    document = doc.get("document") or {}
    tracking = document.get("tracking") or {}
    advisory_id = (tracking.get("id") or "").strip()
    title = (document.get("title") or advisory_id).strip()
    release_dt = parse_datetime_utc(tracking.get("current_release_date")) or fallback_dt

    url = ""
    is_cisa = source.get("id") == "cisa_csaf_ot"
    refs = document.get("references") or []
    if is_cisa:
        for ref in refs:
            u = (ref.get("url") or "").strip()
            if "cisa.gov/news-events/ics-advisories" in u or "cisa.gov/news-events/ics-medical-advisories" in u:
                url = u
                break
        if not url and advisory_id:
            slug = advisory_id.lower()
            prefix = "ics-medical-advisories" if slug.startswith("icsma-") else "ics-advisories"
            url = f"https://www.cisa.gov/news-events/{prefix}/{slug}"
    else:
        for ref in refs:
            u = (ref.get("url") or "").strip()
            if u.startswith("http") and not u.lower().endswith((".json", ".asc", ".sha256", ".sha512")):
                url = u
                break
        if not url:
            for ref in refs:
                u = (ref.get("url") or "").strip()
                if u.startswith("http"):
                    url = u
                    break
    if not url:
        url = fallback_url

    note_paragraphs = [
        clean_html(n.get("text"))
        for n in (document.get("notes") or [])
        if (n.get("category") or "").lower() in ("summary", "general", "details", "description", "other") and n.get("text")
    ]
    note_paragraphs = [p for p in note_paragraphs if len(p) >= 35][:8]
    summary = " ".join(note_paragraphs)[:1800]

    vendors: list[str] = []
    products: list[str] = []
    _extract_csaf_products((doc.get("product_tree") or {}).get("branches") or [], vendors, products)
    if not vendors and source.get("default_vendor"):
        vendors.append(source["default_vendor"])

    cves: list[str] = []
    best_score: float | None = None
    best_severity: str | None = None
    best_vector: str | None = None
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
                        best_vector = block.get("vectorString")
        for rem in vuln.get("remediations") or []:
            det = clean_html(rem.get("details"))
            if det and det not in mitigations:
                mitigations.append(det)

    if is_cisa and advisory_id and advisory_id not in title:
        full_title = f"CISA ICS Advisory ({advisory_id}): {title}"
    elif advisory_id and advisory_id not in title:
        full_title = f"{source['name']} ({advisory_id}): {title}"
    else:
        full_title = title

    return {
        "source_id": source["id"],
        "category": source["category"],
        "source_name": source["name"],
        "source_priority": source.get("priority", 116),
        "lang": source.get("lang", "en"),
        "topic_filter": source.get("topic_filter"),
        "is_gnews": False,
        "title": full_title,
        "author": source.get("author") or source["name"],
        "description": summary,
        "paragraphs": note_paragraphs,
        "url": url,
        "published_at": release_dt.isoformat(),
        "ot": {
            "advisory_id": advisory_id or None,
            "vendors": vendors[:6],
            "products": products[:8],
            "cves": cves[:8],
            "cvss_score": best_score,
            "cvss_severity": best_severity,
            "cvss_vector": best_vector,
            "mitigations": " ".join(mitigations[:2])[:600] if mitigations else None,
            "mitigations_list": mitigations[:5],
            "kev": False,
            "kev_due_date": None,
            "ransomware_use": None,
            "cve_details": [],
        },
    }


def _fetch_csaf_csv(source: dict[str, Any]) -> list[dict[str, Any]]:
    raw_csv = _http_get_cached(source["url"]).decode("utf-8", errors="replace")
    base_url = source.get("csaf_base_url") or _CSAF_BASE
    reader = csv.reader(io.StringIO(raw_csv))
    now = datetime.now(timezone.utc)
    win_h = OT_FALLBACK_WINDOW_HOURS if source.get("category") == "ot_ics" else FALLBACK_WINDOW_HOURS
    cutoff = now - timedelta(hours=win_h + 6)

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
        if dt < now - timedelta(days=12) or len(recent_paths) >= 12:
            break

    items: list[dict[str, Any]] = []
    for rel_path, csv_dt in recent_paths:
        doc_url = urllib.parse.urljoin(base_url, rel_path)
        try:
            doc = json.loads(_http_get(doc_url, timeout=10))
            items.append(_parse_csaf_document(doc, source, csv_dt, doc_url))
        except Exception as exc:
            logger.warning("Failed fetching CSAF %s (%s): %s", source["id"], rel_path, exc)
    return items


def _fetch_csaf_rolie(source: dict[str, Any]) -> list[dict[str, Any]]:
    feed_data = json.loads(_http_get_cached(source["url"], timeout=12))
    entries = (feed_data.get("feed") or {}).get("entry") or []
    now = datetime.now(timezone.utc)
    win_h = OT_FALLBACK_WINDOW_HOURS if source.get("category") == "ot_ics" else FALLBACK_WINDOW_HOURS
    cutoff = now - timedelta(hours=win_h + 6)

    recent_entries: list[tuple[str, datetime]] = []
    for entry in entries:
        dt = parse_datetime_utc(entry.get("updated") or entry.get("published"))
        if not dt or dt < cutoff:
            continue
        doc_url = ""
        for lnk in entry.get("link") or []:
            if (lnk.get("rel") or "").lower() == "self" and lnk.get("href"):
                doc_url = str(lnk["href"]).strip()
                break
        if not doc_url:
            content = entry.get("content") or {}
            if isinstance(content, dict) and content.get("src"):
                doc_url = str(content["src"]).strip()
        if doc_url:
            recent_entries.append((urllib.parse.urljoin(source["url"], doc_url), dt))
        if len(recent_entries) >= 10:
            break

    items: list[dict[str, Any]] = []
    for doc_url, entry_dt in recent_entries:
        try:
            doc = json.loads(_http_get(doc_url, timeout=10))
            items.append(_parse_csaf_document(doc, source, entry_dt, doc_url))
        except Exception as exc:
            logger.warning("Failed fetching ROLIE CSAF %s (%s): %s", source["id"], doc_url, exc)
    return items


def _fetch_cisa_kev(source: dict[str, Any]) -> list[dict[str, Any]]:
    data = json.loads(_http_get_cached(source["url"], timeout=14))
    vulns = data.get("vulnerabilities") or []
    kev_map = {(v.get("cveID") or "").strip().upper(): v for v in vulns if v.get("cveID")}
    with _KEV_LOCK:
        _KEV_BY_CVE.clear()
        _KEV_BY_CVE.update(kev_map)

    now = datetime.now(timezone.utc)
    win_h = OT_FALLBACK_WINDOW_HOURS if source.get("category") == "ot_ics" else FALLBACK_WINDOW_HOURS
    cutoff = now - timedelta(hours=win_h + 18)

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
        due_date = (v.get("dueDate") or "").strip() or None
        ransomware = (v.get("knownRansomwareCampaignUse") or "").strip() or None

        title = f"CISA KEV — {vendor} {product}: {vuln_name}" if vuln_name else f"CISA KEV — {vendor} {product} ({cve})"
        paras = [p for p in [short_desc, action] if p]
        items.append(
            {
                "source_id": source["id"],
                "category": source["category"],
                "source_name": "CISA KEV",
                "source_priority": source.get("priority", 112),
                "lang": "en",
                "topic_filter": source.get("topic_filter"),
                "is_gnews": False,
                "title": title,
                "author": "CISA",
                "description": short_desc,
                "paragraphs": paras,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "published_at": dt.isoformat(),
                "ot": {
                    "advisory_id": None,
                    "vendors": [vendor] if vendor else [],
                    "products": [product] if product else [],
                    "cves": [cve],
                    "cvss_score": None,
                    "cvss_severity": None,
                    "cvss_vector": None,
                    "mitigations": action or None,
                    "mitigations_list": [action] if action else [],
                    "kev": True,
                    "kev_due_date": due_date,
                    "ransomware_use": ransomware if ransomware == "Known" else None,
                    "cve_details": [],
                },
            }
        )
    return items


def fetch_cve_metadata(cve_id: str, store: EncryptedStateStore) -> dict[str, Any] | None:
    cve_norm = cve_id.strip().upper()
    if not CVE_REGEX.fullmatch(cve_norm):
        return None
    cached = store.get_cached_cve(cve_norm)
    if cached is not None and "cvss_vector" in cached and "description" in cached:
        return cached
    try:
        raw = _http_get(f"https://cveawg.mitre.org/api/cve/{urllib.parse.quote(cve_norm)}", timeout=8)
        data = json.loads(raw)
    except Exception:
        return cached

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

    descriptions = [
        clean_html(d.get("value"))
        for d in (cna.get("descriptions") or [])
        if d.get("value") and (d.get("lang") or "en").lower().startswith("en")
    ]
    cve_desc = descriptions[0][:750] if descriptions else None

    best_score: float | None = None
    best_severity: str | None = None
    best_vector: str | None = None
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
                    best_vector = m.get("vectorString")

    solutions = [clean_html(s.get("value")) for s in (cna.get("solutions") or []) if s.get("value")]
    workarounds = [clean_html(w.get("value")) for w in (cna.get("workarounds") or []) if w.get("value")]
    mitigation_parts = [x for x in (solutions + workarounds) if x]

    payload = {
        "cve_id": cve_norm,
        "description": cve_desc,
        "vendors": vendors[:5],
        "products": products[:6],
        "cvss_score": best_score,
        "cvss_severity": best_severity,
        "cvss_vector": best_vector,
        "mitigations": " ".join(mitigation_parts[:2])[:700] if mitigation_parts else None,
        "mitigations_list": mitigation_parts[:4],
    }
    store.save_cached_cve(cve_norm, payload)
    return payload


def enrich_direct_article_page(item: dict[str, Any]) -> None:
    """Politely fetch rich multi-paragraph text, author, and real CVE IDs for the final selected ~32 direct articles."""
    if item.get("is_gnews"):
        return
    url = item.get("url", "")
    if (
        not url.startswith("http")
        or url.lower().endswith((".pdf", ".json"))
        or "nvd.nist.gov/vuln/detail/" in url
        or "cisa.gov/news-events/ics" in url
    ):
        return

    existing_paras = list(item.get("paragraphs") or [])
    existing_len = sum(len(p) for p in existing_paras)
    needs_depth = existing_len < 1600 or len(existing_paras) < 4
    needs_ot_cves = item.get("category") in ("ot_ics", "cybersecurity") and not ((item.get("ot") or {}).get("cves"))
    if not needs_depth and not needs_ot_cves:
        return

    try:
        raw_html = _http_get(url, timeout=7).decode("utf-8", errors="ignore")
    except Exception:
        return

    if not item.get("author"):
        auth_m = re.search(
            r'<meta[^>]+name=["\']author["\'][^>]+content=["\']([^"\']{2,70})["\']',
            raw_html,
            re.IGNORECASE,
        )
        if auth_m:
            item["author"] = clean_html(auth_m.group(1))

    if needs_depth or needs_ot_cves:
        page_paras = extract_paragraphs_from_html(
            raw_html,
            max_paragraphs=10,
            max_total_chars=3800,
            title_hint=item.get("title"),
        )
        if needs_depth:
            if page_paras and sum(len(p) for p in page_paras) > existing_len:
                item["paragraphs"] = page_paras
                # Also upgrade description if the RSS snippet was truncated with [...] or short.
                if existing_len < 300 or "[...]" in item.get("description", ""):
                    item["description"] = " ".join(page_paras[:3])[:1400]
            elif not existing_paras:
                og_match = re.search(
                    r'<meta[^>]+(?:property|name)=["\'](?:og:description|description)["\'][^>]+content=["\']([^"\']{55,480})["\']',
                    raw_html,
                    re.IGNORECASE,
                )
                if og_match:
                    og_text = clean_html(og_match.group(1))
                    if og_text and og_text.lower().strip(". ") != item["title"].lower().strip(". "):
                        item["paragraphs"] = [og_text]
                        if len(item.get("description", "")) < 100:
                            item["description"] = og_text

        if needs_ot_cves:
            body_text = " ".join(
                [item.get("title", ""), item.get("description", ""), " ".join(page_paras or item.get("paragraphs") or [])]
            )
            found_cves = sorted({m.upper() for m in CVE_REGEX.findall(body_text)})
            if found_cves:
                ot = dict(item.get("ot") or {})
                ot["cves"] = found_cves[:6]
                item["ot"] = ot


def extract_and_enrich_ot(item: dict[str, Any], store: EncryptedStateStore) -> dict[str, Any] | None:
    if item.get("category") not in ("ot_ics", "cybersecurity"):
        return None

    existing = item.get("ot") or {}
    combined_text = " ".join(
        [item.get("title", ""), item.get("description", ""), " ".join(item.get("paragraphs") or [])]
    )

    cves = list(existing.get("cves") or [])
    for found in CVE_REGEX.findall(combined_text):
        u = found.upper()
        if u not in cves:
            cves.append(u)

    vendors = list(existing.get("vendors") or [])
    products = list(existing.get("products") or [])
    cvss_score = existing.get("cvss_score")
    cvss_severity = existing.get("cvss_severity")
    cvss_vector = existing.get("cvss_vector")
    mitigations = existing.get("mitigations")
    mitigations_list = list(existing.get("mitigations_list") or [])
    if mitigations and mitigations not in mitigations_list:
        mitigations_list.insert(0, mitigations)
    kev = bool(existing.get("kev"))
    kev_due_date = existing.get("kev_due_date")
    ransomware_use = existing.get("ransomware_use")
    advisory_id = existing.get("advisory_id")
    cve_details: list[dict[str, Any]] = []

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
                due = (kev_entry.get("dueDate") or "").strip() or None
                rw = (kev_entry.get("knownRansomwareCampaignUse") or "").strip() or None
                if vp and vp not in vendors:
                    vendors.append(vp)
                if pr and pr not in products:
                    products.append(pr)
                if due and not kev_due_date:
                    kev_due_date = due
                if rw == "Known":
                    ransomware_use = "Known"
                if act and act not in mitigations_list:
                    mitigations_list.insert(0, act)
                if act and not mitigations:
                    mitigations = act

    for cve in cves[:5]:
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
                if meta.get("cvss_vector"):
                    cvss_vector = meta["cvss_vector"]
        elif meta.get("cvss_vector") and not cvss_vector:
            cvss_vector = meta["cvss_vector"]
        for m_item in meta.get("mitigations_list") or []:
            if m_item and m_item not in mitigations_list:
                mitigations_list.append(m_item)
        if not mitigations and meta.get("mitigations"):
            mitigations = meta["mitigations"]
        cve_details.append(
            {
                "cve": cve,
                "description": meta.get("description"),
                "cvss_score": meta.get("cvss_score"),
                "cvss_severity": meta.get("cvss_severity"),
            }
        )

    if not vendors:
        known_ci_vendors = [
            "Siemens", "Rockwell Automation", "Schneider Electric", "Mitsubishi Electric",
            "Honeywell", "GE Vernova", "Emerson", "Yokogawa", "Omron", "Moxa",
            "Advantech", "Phoenix Contact", "Beckhoff", "Pilz", "Festo",
            "Janitza", "Turck", "Weidmüller", "Unitronics", "Eaton",
            "Inductive Automation", "Delta Electronics", "Hitachi Energy",
            "Johnson Controls", "Xona", "Nozomi Networks",
            "GL.iNet", "Fortinet", "Ivanti", "Cisco", "Palo Alto Networks", "ScyllaDB", "Adminer",
        ]
        known_cs_vendors = ["ABB", "B&R", "WAGO", "CODESYS", "SICK", "AVEVA", "F5"]
        low_text = combined_text.lower()
        for kv in known_ci_vendors:
            if re.search(rf"\b{re.escape(kv.lower())}\b", low_text):
                vendors.append(kv)
        for kv in known_cs_vendors:
            if re.search(rf"\b{re.escape(kv)}\b", combined_text):
                vendors.append(kv)

    if not mitigations_list:
        for sent in re.split(r"(?<=[.!?])\s+", f"{item.get('description', '')} {item.get('title', '')}"):
            if re.search(
                r"\b(patch|update to|upgrade to|mitigat|workaround|firmware|aggiornare|aggiornamento alla versione|mitigazion|disabilitare)\b",
                sent,
                re.IGNORECASE,
            ):
                mitigations = sent.strip()[:420]
                mitigations_list.append(mitigations)
                break

    if mitigations_list and not mitigations:
        mitigations = mitigations_list[0]

    if not any([advisory_id, vendors, products, cves, cvss_score is not None, mitigations_list, kev]):
        return None

    return {
        "advisory_id": advisory_id,
        "vendors": vendors[:6],
        "products": products[:8],
        "cves": cves[:6],
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "mitigations": mitigations,
        "mitigations_list": mitigations_list[:5],
        "kev": kev,
        "kev_due_date": kev_due_date,
        "ransomware_use": ransomware_use,
        "cve_details": cve_details[:5],
    }


_GNEWS_LOCK = threading.Lock()


def _fetch_single_source(
    source: dict[str, Any], store: EncryptedStateStore
) -> tuple[str, list[dict[str, Any]], bool]:
    sid = source["id"]
    try:
        stype = source["type"]
        if stype in ("cisa_csaf", "csaf_csv"):
            items = _fetch_csaf_csv(source)
        elif stype == "csaf_rolie":
            items = _fetch_csaf_rolie(source)
        elif stype == "cisa_kev":
            items = _fetch_cisa_kev(source)
        elif stype == "gnews":
            with _GNEWS_LOCK:
                raw = _http_get_cached(source["url"])
                time.sleep(0.45)
            items = _parse_rss_or_atom(source, raw)
        else:
            raw = _http_get_cached(source["url"])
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
    with _RUN_HTTP_LOCK:
        _RUN_HTTP_CACHE.clear()
    store.prune_sources({s["id"] for s in SOURCES})

    all_items: list[dict[str, Any]] = []
    ok_count = 0
    fallback_count = 0
    failed_sources: list[str] = []

    with ThreadPoolExecutor(max_workers=14) as pool:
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
