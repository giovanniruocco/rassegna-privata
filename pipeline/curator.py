"""News curation, deduplication, importance ranking, batched Italian translation, and rich reader details."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from .config import (
    CATEGORIES,
    FALLBACK_WINDOW_HOURS,
    ITEMS_PER_CATEGORY,
    OT_FALLBACK_WINDOW_HOURS,
    PRIMARY_WINDOW_HOURS,
    REFRESH_CADENCE_MINUTES,
    TOP_STORIES_COUNT,
    USER_AGENT,
)
from .crypto_store import EncryptedStateStore, utc_now_iso
from .feeds import (
    enrich_direct_article_page,
    extract_and_enrich_ot,
    fetch_all_sources,
    parse_datetime_utc,
)

logger = logging.getLogger("rassegna.curator")
_TRANSLATE_LOCK = threading.Lock()

_REJECT_SPONSORED = re.compile(
    r"("
    r"\bsponsored\b|\bpartner content\b|\badvertorial\b|\bpubbliredazionale\b|"
    r"\bbest deals?\b|\bdeals? of the day\b|\bdiscounted\b|\bin saldo\b|\bsave \$?\d+\b|\bsave up to\b|\d+%\s*off|"
    r"scont[io]\s+fino|sul primo anno|\bin offerta\b|\bpromozione\b|protezione per \d+ dispositivi|"
    r"\blowest price\b|\ball-time low\b|\bgift guide\b|\bbuying guide\b|\bwhere to buy\b|"
    r"\bcoupon\b|\bpromo code\b|codice sconto|offerta amazon|offerte amazon|black friday|cyber monday|"
    r"\baffiliate\b|\bpromoted\b|\bgiveaway\b|accessories on sale"
    r")",
    re.IGNORECASE,
)

_REJECT_RUMOR = re.compile(
    r"\b("
    r"rumou?rs?|rumou?red|unconfirmed|allegedly|speculation|gossip|"
    r"leaked? render|leaker|tipster|indiscrezioni non confermate|voci di corridoio|"
    r"could reportedly|might reportedly"
    r")\b",
    re.IGNORECASE,
)

_REJECT_CLICKBAIT_FLUFF = re.compile(
    r"("
    r"you won['’]t believe|this one trick|mind-blowing|shocking reason|"
    r"oroscopo|horoscope|crossword|wordle|quiz\b|ricetta\b|negroni|"
    r"animal oddballs|in memoriam:.*films|"
    r"gli avvenimenti di (lunedì|martedì|mercoledì|giovedì|venerdì|sabato|domenica)|"
    r"ecco le \d+ notizie più lette|notizie più lette del 20|video più visti|più visti nel 20|"
    r"here['’]s what you should do with your old|do you like gta|"
    r"daily ot security news:|help center|developer community|newsletter round\b|"
    r"in other news:|discussion:|debate:|most read of 202"
    r")",
    re.IGNORECASE,
)

_TECH_KEEP = re.compile(
    r"\b("
    r"apple|microsoft|google|linux|windows|macos|ios|android|chrome|firefox|safari|"
    r"cpu|gpu|chip|semiconductor|nvidia|amd|intel|arm|qualcomm|tsmc|"
    r"software|hardware|kernel|cloud|server|database|open[- ]source|github|rust|python|"
    r"security|privacy|encryption|vulnerability|breach|malware|ransomware|"
    r"network|5g|wi-fi|satellite|starlink|quantum|robot|drone|usb|ssd|ram|"
    r"antitrust|regulation|browser|app store|smartphone|laptop|handheld|pc|os3|gadget|tech|"
    r"informatica|tecnologia|digitale|computer|cybersicurezza|occhiali intelligenti|smart glasses"
    r")\b",
    re.IGNORECASE,
)

_TECH_REJECT = re.compile(
    r"\b(movie review|film review|tv review|cocktail|recipe|clint eastwood|board game|book review|album review|gta vi|smoke alarm)\b",
    re.IGNORECASE,
)

_OT_STRICT_KEEP = re.compile(
    r"\b("
    r"ics\b|ot\b|scada|plc\b|plcs\b|hmi\b|rtu\b|dcs\b|iiot|bms\b|"
    r"modbus|dnp3|opc[- ]ua|bacnet|profinet|profibus|ethercat|iec\s*61850|iec\s*62443|"
    r"operational technology|industrial control|industrial cyber|industrial automation|sistemi industriali|reti industriali|"
    r"infrastrutture critiche|critical infrastructure|industrielle steuerung|"
    r"icsa-|icsma-|sevd-|ssa-\d{5,}|vde-\d{4}-|dragos|claroty|team82|nozomi|waterfall security|xona\b|"
    r"siemens|simatic|scalance|ruggedcom|rockwell automation|allen-bradley|factorytalk|"
    r"schneider electric|ecostruxure|modicon|triconex|mitsubishi electric|melsec|"
    r"honeywell|relion|emerson|yokogawa|omron|moxa|advantech|phoenix contact|wago|delta electronics|"
    r"hitachi energy|johnson controls|ge vernova|beckhoff|twincat|codesys|pilz\b|festo\b|pepperl|"
    r"endress|hima\b|janitza|turck\b|weidm[uü]ller|unitronics|inductive automation|eaton\b|sma solar|"
    r"power grid|energy grid|electric grid|grid operator|substation|water utility|water treatment|wastewater|"
    r"pipeline|refinery|manufacturing plant|industrial plant|energy firms?|energy company|"
    r"rete elettrica|centrale elettrica|operatore energetico|stromnetz|energieversorger|a2a\b|enel\b|terna\b|snam\b|kelag\b"
    r")\b",
    re.IGNORECASE,
)

_OT_STRICT_KEEP_CS = re.compile(r"\b(AVEVA|SICK|ABB|B&R|ifm)\b")

_OT_STRICT_REJECT = re.compile(
    r"\b("
    r"million dollar baby|hilary swank|baby|actor|actress|celebrity|"
    r"coinbase|crypto|bitcoin|nexi|credit card|cvv|skimmer|wordpress|scylladb|catdv|movable type|"
    r"vodafone|cellphone|rogers|kali linux|dora\b|banca d['’]italia|windows smb|rdma|leak site|"
    r"bollette|lega:|sustainability tracker|esg\b|earnings|quarterly|"
    r"hospital it|orlando health|gps spoofing|passenger planes|british flights|payment firms|telecommunications"
    r")\b",
    re.IGNORECASE,
)

_OT_SECURITY_ACTION = re.compile(
    r"\b("
    r"cyber|security|sicurezza informatica|vulnerabilit|cve-\d{4}-|zero-day|0-day|cvss|"
    r"ransomware|malware|backdoor|breach|violazione|attacco|attacchi|hacker|attackers?|"
    r"missing authentication|unauthenticated|authentication bypass|flaw|rce|remote code|"
    r"icsa-|icsma-|advisory|patch|exploit|upgrade to|update to|botnet|spoofing|wiper"
    r")\b",
    re.IGNORECASE,
)

_CYBER_GENERAL_KEEP = re.compile(
    r"\b("
    r"cyber|security|sicurezza informatica|vulnerabilit|cve-\d{4}-|zero-day|0-day|cvss|"
    r"ransomware|malware|backdoor|phishing|skimmer|breach|violazione|attacco|attacchi|hacker|attackers?|"
    r"cisa|kev\b|csirt|acn\b|dora\b|nis2|cra\b|patch|exploit|botnet|ddos|firewall|vpn|rce|spoofing|flaw|fraud"
    r")\b",
    re.IGNORECASE,
)

_CYBER_GENERAL_REJECT = re.compile(
    r"("
    r"\bkali linux.*released with\b|\bbest vpn\b|\bantivirus review\b|"
    r"help\s*&\s*tech support|help and support|removal help|\bbsod\b|blue screen of death|"
    r"to my laptop|on my laptop|general security$|newsletter round\b|avast antivirus"
    r")",
    re.IGNORECASE,
)

_AI_KEEP = re.compile(
    r"\b("
    r"ai\b|a\.i\.|artificial intelligence|intelligenza artificiale|"
    r"llm|openai|chatgpt|anthropic|claude|deepmind|gemini|meta ai|llama|mistral|xai|grok|"
    r"hugging face|machine learning|neural|foundation model|agentic|ai agent|copilot|"
    r"diffusion|inference|training|transformer|benchmark|ai safety|ai act"
    r")\b",
    re.IGNORECASE,
)

_AI_REJECT = re.compile(
    r"\b(sam altman movie|movie|film|help center|developer community|usage limit problem|travellers?|travelers?)\b",
    re.IGNORECASE,
)

_FINANCE_KEEP = re.compile(
    r"\b("
    r"borsa|mercati|azioni|titoli|obbligazioni|btp|spread|banche|banca|bce|ecb|fed\b|federal reserve|"
    r"boj|bank of japan|inflazione|inflation|pil\b|gdp|tassi|interest rate|rates|recession|"
    r"economia|economy|finanza|finance|wall street|nasdaq|s&p|nikkei|ftse|piazza affari|"
    r"trimestrale|earnings|revenue|profit|ipo|m&a|acquisizione|fusione|dividendo|"
    r"tariff|dazi|trade|petrolio|oil price|crude|gas|energia|valuta|euro|dollar|yen|oro|gold|bitcoin|"
    r"debito|spending|stimulus|semiconduttori|chipmaker|bond|yield|markets?|stocks?|industria|megawatt|batterie"
    r")\b",
    re.IGNORECASE,
)

_FINANCE_REJECT = re.compile(
    r"(oil spill|mass stabbing|drone crashed|airstrike|celebrity|cinema e audiovisivo|fondo nuovi nati|bambini nati|ricicla i regali|riciclano gli avanzi|avanzi di natale|contro spesa)",
    re.IGNORECASE,
)

_XBOX_KEEP = re.compile(
    r"\b("
    r"xbox|game pass|microsoft gaming|xbox game studios|phil spencer|"
    r"halo\b|forza\b|fable\b|gears of war|starfield|elder scrolls|doom\b|call of duty|"
    r"bethesda|activision blizzard|obsidian|playground games|ninja theory|"
    r"xcloud|xbox cloud|xbox ally|xbox series|xbox wire|quick resume"
    r")\b",
    re.IGNORECASE,
)

_XBOX_REJECT = re.compile(
    r"\b(accessories|wallpaper|windows xp|bliss homage|gamenative|android|windows 11 better)\b",
    re.IGNORECASE,
)

_STOPWORDS = {
    "the", "a", "an", "to", "of", "in", "on", "for", "and", "or", "with", "at", "by", "from",
    "is", "are", "was", "were", "as", "it", "its", "that", "this", "new", "after", "over",
    "into", "about", "more", "than", "will", "says", "said", "have", "has", "their", "they",
    "il", "lo", "la", "i", "gli", "le", "un", "una", "di", "del", "della", "dei", "delle",
    "da", "in", "con", "su", "per", "tra", "fra", "e", "o", "che", "si", "nel", "nella", "al", "alla",
}


def _passes_filters(item: dict[str, Any]) -> bool:
    title = item.get("title", "").strip()
    desc = item.get("description", "")
    url = item.get("url", "")
    combined = f"{title} {desc}"

    if not title or title.startswith("-") or len(re.findall(r"[A-Za-zÀ-ÿ0-9]", title)) < 16:
        return False
    if _REJECT_SPONSORED.search(combined) or _REJECT_RUMOR.search(title) or _REJECT_CLICKBAIT_FLUFF.search(title):
        return False
    if "help.openai.com" in url or "community.openai.com" in url or "/forums/" in url:
        return False

    tfilter = item.get("topic_filter")
    scope = title if item.get("is_gnews") else combined
    if tfilter == "tech":
        if _TECH_REJECT.search(title) or not _TECH_KEEP.search(scope):
            return False
    elif tfilter == "ot_strict":
        # Strict OT/ICS gate: reject non-OT IT/consumer/celebrity items and require genuine OT/ICS terms.
        ot_scope = title if item.get("is_gnews") else combined
        if _OT_STRICT_REJECT.search(title) or not (
            _OT_STRICT_KEEP.search(ot_scope) or _OT_STRICT_KEEP_CS.search(ot_scope)
        ):
            return False
        # For broad queries, also ensure it is a cybersecurity/incident/vulnerability story (not an ESG/earnings blurb).
        if item.get("is_gnews") and not _OT_SECURITY_ACTION.search(title):
            return False
    elif tfilter == "cyber_general":
        if _CYBER_GENERAL_REJECT.search(title) or not _CYBER_GENERAL_KEEP.search(scope):
            return False
    elif tfilter == "ai":
        if _AI_REJECT.search(title) or not _AI_KEEP.search(title):
            return False
    elif tfilter == "finance":
        if _FINANCE_REJECT.search(combined) or not _FINANCE_KEEP.search(scope):
            return False
    elif tfilter == "xbox":
        if _XBOX_REJECT.search(title) or not _XBOX_KEEP.search(title):
            return False

    return True


def _canonical_url(url: str) -> str:
    try:
        p = urllib.parse.urlsplit(url.strip())
        query = urllib.parse.parse_qsl(p.query, keep_blank_values=False)
        clean_q = [(k, v) for k, v in query if not k.lower().startswith(("utm_", "fbclid", "gclid", "ref", "oc"))]
        return urllib.parse.urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path.rstrip("/"), urllib.parse.urlencode(clean_q), ""))
    except Exception:
        return url.strip()


def _stemmed_tokens(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9àèéìòù]{3,}", title.lower())
    return {w[:5] for w in words if w not in _STOPWORDS}


_INCIDENT_ANCHORS = {"a2a", "nexi", "xona", "orlan", "roger", "coinb", "admin", "scyll"}
_INCIDENT_ACTIONS = {"attac", "breac", "hack", "hacke", "cyber", "vulne", "explo", "outag", "flaw", "theft", "stole", "furto"}


def _are_duplicates(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if _canonical_url(a["url"]) == _canonical_url(b["url"]):
        return True
    a_cves = set((a.get("ot") or {}).get("cves") or [])
    b_cves = set((b.get("ot") or {}).get("cves") or [])
    if a_cves and b_cves and (a_cves & b_cves):
        return True

    ta = _stemmed_tokens(a["title"])
    tb = _stemmed_tokens(b["title"])
    if not ta or not tb:
        return False
    inter_set = ta & tb
    inter = len(inter_set)
    jaccard = inter / len(ta | tb)
    contain = inter / min(len(ta), len(tb))
    if inter >= 4 or jaccard >= 0.32 or (inter >= 3 and contain >= 0.50):
        return True

    # Catch cross-language or differently worded coverage of the same cyber incident (e.g., Nexi, A2A, Orlando Health, Coinbase).
    if (inter_set & _INCIDENT_ANCHORS) and ((ta & _INCIDENT_ACTIONS) and (tb & _INCIDENT_ACTIONS)):
        return True

    if a.get("source_name") == b.get("source_name") and inter >= 2:
        if abs(float(a.get("age_hours", 0)) - float(b.get("age_hours", 100))) <= 0.3:
            return True
    return False


def _compute_importance(item: dict[str, Any], age_hours: float) -> float:
    score = float(item.get("source_priority", 80))
    text = f"{item.get('title', '')} {item.get('description', '')}".lower()
    cat = item.get("category")

    if not item.get("is_gnews") and len(item.get("description", "")) >= 90:
        score += 12.0

    corrob = int(item.get("corroboration_count", 1))
    score += min(34.0, (corrob - 1) * 15.0)

    if cat == "ot_ics":
        ot = item.get("ot") or {}
        if ot.get("kev"):
            score += 34.0
        if ot.get("advisory_id"):
            score += 24.0
        if ot.get("cvss_score") is not None:
            score += float(ot["cvss_score"]) * 4.5
        if ot.get("cves"):
            score += 12.0
        if re.search(
            r"\b(zero-day|0-day|actively exploited|ransomware|scada|plc|critical infrastructure|grid|energy|"
            r"unauthenticated|missing authentication|rce|remote code execution|xona|a2a|siemens|rockwell|schneider|abb|beckhoff|wago|phoenix contact)\b",
            text,
        ):
            score += 18.0
        if re.search(r"\b(csirt|acn|cisa|cert@vde|bsi|ncsc|dragos|claroty|nozomi|waterfall)\b", text):
            score += 12.0
    elif cat == "cybersecurity":
        ot = item.get("ot") or {}
        if ot.get("kev"):
            score += 34.0
        if ot.get("cvss_score") is not None:
            score += float(ot["cvss_score"]) * 4.2
        if ot.get("cves"):
            score += 14.0
        if re.search(
            r"\b(zero-day|0-day|actively exploited|ransomware|supply[- ]chain|rce|remote code execution|"
            r"unauthenticated|authentication bypass|critical vulnerability|data breach|backdoor|botnet|espionage|apt\d*)\b",
            text,
        ):
            score += 16.0
        if re.search(
            r"\b(csirt|acn|cisa|dora|nis2|banca d['’]italia|nexi|microsoft|linux|cisco|fortinet|ivanti|vmware|chrome|apple)\b",
            text,
        ):
            score += 10.0
    elif cat == "informatica":
        if re.search(r"\b(zero-day|security|vulnerability|linux|kernel|apple|microsoft|google|nvidia|amd|intel|antitrust|regulation|outage|quantum|chip|open[- ]source)\b", text):
            score += 16.0
        if re.search(r"\b(release|launches|announces|breaks|critical|major|ban|lawsuit|os3|update)\b", text):
            score += 8.0
    elif cat == "ia":
        if re.search(r"\b(openai|anthropic|deepmind|gemini|claude|meta|llama|hugging face|agentic|safety|regulation|benchmark|reasoning|model)\b", text):
            score += 16.0
        if re.search(r"\b(release|launch|model|breakthrough|policy|lawsuit|copyright|publishers)\b", text):
            score += 8.0
    elif cat == "finanza":
        if re.search(r"\b(bce|ecb|fed|federal reserve|boj|inflazione|inflation|tassi|rates|borsa|nikkei|wall street|pil|gdp|banche|tariff|dazi|stimulus|spending|semiconduttori|acquisizione)\b", text):
            score += 18.0
        if re.search(r"\b(record|high|surge|drop|hike|cut|crisis|deal|acquisition|billion|miliardi|bankitalia)\b", text):
            score += 8.0
    elif cat == "attualita":
        if re.search(r"\b(italia|governo|parlamento|ue|europa|nato|onu|usa|cina|russia|ucraina|medio oriente|israele|gaza|libano|iran|elezioni|terremoto|emergenza|guerra|tregua|drone|attacco|cuba)\b", text):
            score += 18.0
    elif cat == "xbox":
        if item.get("source_name") == "Xbox Wire":
            score += 18.0
        if re.search(r"\b(game pass|xbox series|console|hardware|handheld|quick resume|xbox game studios|exclusive|release|update|ai|cloud gaming)\b", text):
            score += 14.0

    if age_hours <= 24:
        score += 10.0
    elif age_hours <= 48:
        score += 4.0

    return round(score, 2)


def _looks_english(text: str) -> bool:
    hits = len(re.findall(r"\b(the|with|from|that|this|have|will|says|after|over|new|for|and|into)\b", text.lower()))
    it_hits = len(re.findall(r"\b(della|delle|degli|nella|sono|stato|alla|anche|come|più|dopo|verso|sulla|contro)\b", text.lower()))
    return hits >= 3 and hits > it_hits * 2


def _split_for_translate(text: str, max_len: int = 850) -> list[str]:
    if len(text) <= max_len:
        return [text]
    sentences = re.split(r"(?<=[.!?])\s+", text)
    chunks: list[str] = []
    cur = ""
    for s in sentences:
        if len(cur) + len(s) + 1 <= max_len:
            cur = f"{cur} {s}".strip()
        else:
            if cur:
                chunks.append(cur)
            cur = s[:max_len]
    if cur:
        chunks.append(cur)
    return chunks


def _translate_chunk_clients5(chunk: str) -> str | None:
    q = urllib.parse.quote(chunk)
    url = f"https://clients5.google.com/translate_a/t?client=dict-chrome-ex&sl=auto&tl=it&q={q}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    raw = urllib.request.urlopen(req, timeout=8).read().decode("utf-8")
    parsed = json.loads(raw)
    if isinstance(parsed, list) and parsed:
        first = parsed[0]
        if isinstance(first, list) and first:
            return str(first[0]).strip() or None
        if isinstance(first, str):
            return first.strip() or None
    return None


def _translate_chunk_gtx(chunk: str) -> str | None:
    q = urllib.parse.quote(chunk)
    url = f"https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=it&dt=t&q={q}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    raw = urllib.request.urlopen(req, timeout=8).read().decode("utf-8")
    parsed = json.loads(raw)
    seg = "".join(part[0] for part in (parsed[0] or []) if part and part[0]).strip()
    return seg or None


def _translate_chunk_mymemory(chunk: str) -> str | None:
    q = urllib.parse.quote(chunk[:480])
    url = f"https://api.mymemory.translated.net/get?q={q}&langpair=en|it"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    raw = urllib.request.urlopen(req, timeout=8).read().decode("utf-8")
    parsed = json.loads(raw)
    text = ((parsed.get("responseData") or {}).get("translatedText") or "").strip()
    if text and "MYMEMORY WARNING" not in text.upper():
        return text
    return None


def _mask_technical_tokens(text: str) -> tuple[str, list[str]]:
    tokens: list[str] = []

    def _mask(match: re.Match[str]) -> str:
        idx = len(tokens)
        tokens.append(match.group(0))
        return f"__TOK{idx}__"

    masked = re.sub(
        r"\b(?:CISA ICS Advisory|ABB & B&R PSIRT|Siemens ProductCERT|Schneider Electric PSIRT|CVE-\d{4}-\d{4,7}|ICSA-\d{2}-\d{3}-\d{2}|ICSMA-\d{2}-\d{3}-\d{2}|SEVD-\d{4}-\d{3}-\d{2}|SSA-\d{5,7}|VDE-\d{4}-\d{3}|CVSS|CISA KEV|CERT@VDE|Game Pass|Xbox Wire|Quick Resume|ScyllaDB|CatDV|BOD 26-04)\b",
        _mask,
        text,
    )
    return masked, tokens


def _unmask_technical_tokens(text: str, tokens: list[str]) -> str:
    out = text
    for idx, tok in enumerate(tokens):
        out = re.sub(rf"__\s*TOK\s*{idx}\s*__", tok, out, flags=re.IGNORECASE)
    return re.sub(r"\s+([,.;:!?])", r"\1", out).strip()


def translate_to_italian(text: str, source_lang: str, store: EncryptedStateStore) -> str:
    clean = (text or "").strip()
    if not clean:
        return ""
    if source_lang == "it" and not _looks_english(clean):
        return clean

    key = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    cached = store.get_translation(key)
    if cached:
        return cached

    masked, tokens = _mask_technical_tokens(clean)
    try:
        chunks = _split_for_translate(masked, max_len=850)
        out_chunks: list[str] = []
        with _TRANSLATE_LOCK:
            for chunk in chunks:
                seg = None
                for fn in (_translate_chunk_clients5, _translate_chunk_gtx, _translate_chunk_mymemory):
                    try:
                        seg = fn(chunk)
                        if seg:
                            break
                    except Exception:
                        continue
                if not seg:
                    raise RuntimeError("All translation endpoints failed")
                out_chunks.append(seg)
                time.sleep(0.16)
        translated = _unmask_technical_tokens(" ".join(c for c in out_chunks if c), tokens)
        if translated:
            store.save_translation(key, translated)
            return translated
    except Exception as exc:
        logger.warning("Translation fallback to original text: %s", exc)

    return clean


def translate_paragraphs_to_italian(
    paragraphs: list[str], source_lang: str, store: EncryptedStateStore
) -> list[str]:
    """Translate multiple paragraphs efficiently using cache + batched requests."""
    if not paragraphs:
        return []
    result: list[str | None] = [None] * len(paragraphs)
    pending_indices: list[int] = []

    for i, raw in enumerate(paragraphs):
        clean = (raw or "").strip()
        if not clean:
            result[i] = ""
            continue
        if source_lang == "it" and not _looks_english(clean):
            result[i] = clean
            continue
        key = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        cached = store.get_translation(key)
        if cached:
            result[i] = cached
        else:
            pending_indices.append(i)

    # Group pending paragraphs into ~1000-char batches using a delimiter preserved by Google Translate.
    batches: list[list[int]] = []
    cur_batch: list[int] = []
    cur_len = 0
    for idx in pending_indices:
        p_len = len(paragraphs[idx])
        if cur_batch and cur_len + p_len + 10 > 1000:
            batches.append(cur_batch)
            cur_batch = [idx]
            cur_len = p_len
        else:
            cur_batch.append(idx)
            cur_len += p_len + 10
    if cur_batch:
        batches.append(cur_batch)

    sep = "\n\n[[P]]\n\n"
    for batch in batches:
        if len(batch) == 1:
            idx = batch[0]
            result[idx] = translate_to_italian(paragraphs[idx], source_lang, store)
            continue

        joined = sep.join(paragraphs[i].strip() for i in batch)
        masked, tokens = _mask_technical_tokens(joined)
        translated_batch = None
        with _TRANSLATE_LOCK:
            for fn in (_translate_chunk_clients5, _translate_chunk_gtx):
                try:
                    translated_batch = fn(masked)
                    if translated_batch:
                        break
                except Exception:
                    continue
            time.sleep(0.18)

        if translated_batch:
            parts = [p.strip() for p in re.split(r"\[\[\s*P\s*\]\]", translated_batch)]
            if len(parts) == len(batch):
                for idx, part in zip(batch, parts):
                    clean_t = _unmask_technical_tokens(part, tokens)
                    key = hashlib.sha256(paragraphs[idx].strip().encode("utf-8")).hexdigest()
                    store.save_translation(key, clean_t)
                    result[idx] = clean_t
                continue

        # Fallback individually if batch delimiter shifted.
        for idx in batch:
            result[idx] = translate_to_italian(paragraphs[idx], source_lang, store)

    return [p for p in result if p]


def describe_cvss_vector_it(vector: str | None) -> str | None:
    """Translate an official CVSS v3.x vector string into crisp plain Italian without guessing."""
    if not vector or "AV:" not in vector:
        return None
    parts = dict(kv.split(":", 1) for kv in vector.split("/") if ":" in kv)
    labels: list[str] = []
    av = {"N": "Sfruttabile da rete", "A": "Rete adiacente", "L": "Accesso locale", "P": "Accesso fisico"}.get(parts.get("AV"))
    ac = {"L": "Complessità bassa", "H": "Complessità alta"}.get(parts.get("AC"))
    pr = {"N": "Nessuna autenticazione richiesta", "L": "Privilegi bassi richiesti", "H": "Privilegi alti richiesti"}.get(parts.get("PR"))
    ui = {"N": "Nessuna interazione utente", "R": "Interazione utente richiesta"}.get(parts.get("UI"))
    for x in (av, ac, pr, ui):
        if x:
            labels.append(x)
    return " · ".join(labels) if labels else None


def _extract_2_to_3_sentences(text: str, max_chars: int = 440) -> str:
    clean = re.sub(r"\s+", " ", (text or "").strip())
    if not clean:
        return ""
    safe = re.sub(r"\b(U\.S|U\.K|Dr|Mr|Ms|St|Inc|Ltd|vs|v\d)\.", lambda m: m.group(0).replace(".", "§"), clean)
    raw_sents = [s.replace("§", ".").strip() for s in re.split(r"(?<=[.!?])\s+", safe) if s.strip()]
    chosen: list[str] = []
    total = 0
    for s in raw_sents:
        if len(s) < 16 and chosen:
            continue
        if len(chosen) >= 3:
            break
        if total + len(s) > max_chars and len(chosen) >= 2:
            break
        chosen.append(s)
        total += len(s) + 1
    result = " ".join(chosen).strip()
    if result and result[-1] not in ".!?":
        result += "."
    return result


def _extract_key_points(detail_paragraphs: list[str], summary_it: str, max_points: int = 4) -> list[str]:
    """Select 3-4 distinct, high-information Italian factual takeaways from the article paragraphs."""
    all_sents: list[str] = []
    for p in detail_paragraphs:
        safe = re.sub(r"\b(U\.S|U\.K|Dr|Mr|Ms|St|Inc|Ltd|vs|v\d)\.", lambda m: m.group(0).replace(".", "§"), p)
        for s in re.split(r"(?<=[.!?])\s+", safe):
            clean_s = s.replace("§", ".").strip()
            if 55 <= len(clean_s) <= 240:
                all_sents.append(clean_s)

    if len(all_sents) < 3:
        return []

    scored: list[tuple[float, int, str]] = []
    sum_low = summary_it.lower()
    for idx, sent in enumerate(all_sents):
        # Prefer sentences that add NEW information beyond the opening summary.
        overlap_penalty = -3.0 if sent[:45].lower() in sum_low else 0.0
        signal = 0.0
        if re.search(r"\b\d+(?:[.,]\d+)?\s*(%|milioni|miliardi|mila|giorni|mesi|anni|euro|dollari|mw|gb|cvss)\b", sent, re.I):
            signal += 3.5
        if re.search(r"\b(CVE-\d{4}-|patch|aggiornamento|vulnerabilità|blocco|tribunale|governo|accordo|lancio|versione|milioni|miliardi|nuove norme|bankitalia|cisa|csirt)\b", sent, re.I):
            signal += 2.5
        if re.search(r"[«\"']", sent):
            signal += 1.2
        if idx >= 1:
            signal += 1.0
        scored.append((signal + overlap_penalty, idx, sent))

    scored.sort(key=lambda x: (-x[0], x[1]))
    chosen_idx: list[tuple[int, str]] = []
    for _, idx, sent in scored:
        if any(sent[:40].lower() in prev.lower() or prev[:40].lower() in sent.lower() for _, prev in chosen_idx):
            continue
        chosen_idx.append((idx, sent))
        if len(chosen_idx) >= max_points:
            break

    chosen_idx.sort(key=lambda x: x[0])
    return [s for _, s in chosen_idx]


def _build_grounded_summary_it(item: dict[str, Any], title_it: str, desc_it: str) -> str:
    sents = _extract_2_to_3_sentences(desc_it, max_chars=440)
    cat = item.get("category")
    ot = item.get("ot") or {}

    if sents and len(sents) >= 75 and sents.lower().strip(". ") != title_it.lower().strip(". "):
        return sents

    parts: list[str] = []
    if sents and sents.lower().strip(". ") != title_it.lower().strip(". "):
        parts.append(sents)

    if cat in ("ot_ics", "cybersecurity") and ot:
        v_str = ", ".join(ot.get("vendors") or [])
        p_str = ", ".join(ot.get("products") or [])
        c_str = ", ".join(ot.get("cves") or [])
        if v_str or p_str:
            target = f"{v_str} ({p_str})" if (v_str and p_str) else (v_str or p_str)
            parts.append(f"Segnalazione tecnica relativa a {target}, pubblicata da {item['source_name']}.")
        if c_str:
            cvss_txt = f" con punteggio CVSS {ot['cvss_score']:.1f}" if ot.get("cvss_score") is not None else ""
            parts.append(f"Vulnerabilità identificate: {c_str}{cvss_txt}.")
        if ot.get("mitigations_it"):
            mit = _extract_2_to_3_sentences(ot["mitigations_it"], max_chars=210)
            if mit:
                parts.append(mit)
    else:
        source_name = item["source_name"]
        if not parts:
            parts.append(f"Aggiornamento segnalato da {source_name}: {title_it.rstrip('.')}.")
        if item.get("corroboration_count", 1) > 1:
            parts.append("La notizia è stata ripresa da più fonti monitorate nelle ultime ore.")

    return _extract_2_to_3_sentences(" ".join(parts), max_chars=440)


def _build_grounded_why_it_matters(item: dict[str, Any], title_it: str, summary_it: str) -> str:
    cat = item.get("category")
    ot = item.get("ot") or {}
    text = f"{title_it} {summary_it}".lower()

    if cat == "ot_ics":
        if ot.get("kev"):
            score_txt = f" (CVSS {ot['cvss_score']:.1f})" if ot.get("cvss_score") is not None else ""
            target = ", ".join(ot.get("vendors") or []) or "i sistemi OT/ICS coinvolti"
            return (
                f"Inserita nel catalogo CISA KEV come sfruttata attivamente{score_txt}: "
                f"priorità alta di verifica e patching su {target}."
            )
        if ot.get("cvss_score") is not None:
            sc = float(ot["cvss_score"])
            sev_it = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "bassa"}.get(
                (ot.get("cvss_severity") or "").upper(), "rilevante"
            )
            target = ", ".join(ot.get("vendors") or []) or "sistemi OT/ICS"
            return (
                f"Criticità OT/ICS di gravità {sev_it} (CVSS {sc:.1f}) su {target}: "
                "richiede verifica dell'esposizione di rete e applicazione delle mitigazioni ufficiali."
            )
        if re.search(r"\b(a2a|enel|terna|snam|energia|elettric|utility|acqua|idric|grid|pipeline|raffineria|infrastruttur)\b", text):
            return "Riguarda direttamente operatori energetici o infrastrutture critiche, dove incidenti informatici possono avere impatti operativi sui servizi essenziali."
        if re.search(r"\b(xona|gateway|scada|plc|hmi|rtu|siemens|rockwell|schneider|honeywell|abb|modbus|bacnet|accesso remoto)\b", text):
            return "Coinvolge componenti di controllo industriale o gateway di accesso OT: una compromissione può esporre direttamente gli impianti produttivi."
        return "Segnalazione tecnica dedicata alla sicurezza di sistemi OT/ICS, impianti industriali e infrastrutture critiche."

    if cat == "cybersecurity":
        if ot.get("kev"):
            score_txt = f" (CVSS {ot['cvss_score']:.1f})" if ot.get("cvss_score") is not None else ""
            target = ", ".join(ot.get("vendors") or []) or "i sistemi coinvolti"
            return (
                f"Inserita nel catalogo CISA KEV come sfruttata attivamente{score_txt}: "
                f"priorità alta di verifica e patching su {target}."
            )
        if ot.get("cvss_score") is not None:
            sc = float(ot["cvss_score"])
            sev_it = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "bassa"}.get(
                (ot.get("cvss_severity") or "").upper(), "rilevante"
            )
            target = ", ".join(ot.get("vendors") or []) or "sistemi IT coinvolti"
            return (
                f"Vulnerabilità di gravità {sev_it} (CVSS {sc:.1f}) su {target}: "
                "richiede controllo dell'esposizione e aggiornamento tempestivo dei sistemi."
            )
        if re.search(r"\b(csirt|acn|dora|nis2|cra|cyber resilience|banca d['’]italia)\b", text):
            return "Impatta direttamente obblighi di notifica, conformità NIS2/DORA e gestione incidenti per aziende in Italia e UE."
        if re.search(r"\b(skimmer|carte|pagament|nexi|phishing|frodi|credenziali|account|estensione|browser|chrome)\b", text):
            return "Espone utenti e aziende a furto di credenziali, dati di pagamento o compromissione di account su larga scala."
        if re.search(r"\b(ransomware|estorsion|data breach|esfiltrazione|furto dati|attacco)\b", text):
            return "Segnala campagne ransomware o violazioni dati attive con impatto diretto sulla continuità operativa e sulla riservatezza aziendale."
        if re.search(r"\b(cloud|database|codice sorgente|scylladb|ci/cd|supply[- ]chain|npm|github|docker|kubernetes)\b", text):
            return "La compromissione di ambienti cloud, database o pipeline software aumenta il rischio di attacchi supply-chain verso organizzazioni e clienti."
        return "Segnalazione di sicurezza informatica rilevante per la protezione di reti IT, software aziendali e servizi digitali."

    if cat == "ia":
        if re.search(r"\b(editori|traffico|copyright|diritto d['’]autore)\b", text):
            return "Tocca l'equilibrio economico tra motori di risposta IA ed editoria digitale, con possibili ricadute legali e regolatorie."
        if re.search(r"\b(agenti|agentic|sperimentazione|test|sicurezza|comportament)\b", text):
            return "Mostra i limiti e i rischi ancora aperti nell'affidabilità dei modelli autonomi prima della distribuzione su larga scala."
        if re.search(r"\b(lavoro|società|shock|utenti|adozione)\b", text):
            return "Aiuta a leggere gli effetti concreti dell'adozione rapida dell'IA su competenze, organizzazioni e vita quotidiana."
        if re.search(r"\b(open[- ]source|benchmark|modello|release|lancio|api)\b", text):
            return "Definisce lo stato dell'arte tecnico e i costi di accesso ai modelli generativi per sviluppatori e aziende."
        return "Segnale utile per distinguere i progressi reali dell'intelligenza artificiale dall'hype di mercato."

    if cat == "informatica":
        if re.search(r"\b(sicurezza|vulnerabilit|privacy|crittografia|breach|attacc|paesi bassi|tribunale)\b", text):
            return "Incide su privacy, regolamentazione o sicurezza di prodotti molto diffusi in Europa e a livello globale."
        if re.search(r"\b(nvidia|huang|chip|cpu|gpu|semiconduttor)\b", text):
            return "Aiuta a leggere le scelte strategiche e di governance dietro l'ecosistema hardware e chip oggi dominante."
        if re.search(r"\b(hardware|pc|handheld|portatil|linux|windows|apple|google|os3|gadget)\b", text):
            return "Evidenzia la direzione concreta di piattaforme hardware e sistemi operativi per utenti e sviluppatori."
        return "Analisi di riferimento dalle testate tecniche principali su trend e scelte industriali del settore."

    if cat == "finanza":
        if re.search(r"\b(inflazione|tassi|bce|fed|boj|banche centrali|bank of japan)\b", text):
            return "Le decisioni su tassi e inflazione orientano direttamente rendimenti obbligazionari, cambi e valutazioni azionarie."
        if re.search(r"\b(borsa|nikkei|wall street|semiconduttori|rally|dazi|commercio)\b", text):
            return "Riflette i flussi di capitale globali e la reazione dei mercati a tensioni commerciali e ciclo dei semiconduttori."
        if re.search(r"\b(banche|bankitalia|liquidità|succursale|norme)\b", text):
            return "Modifica i requisiti operativi e di vigilanza per gli istituti finanziari attivi sul mercato italiano ed europeo."
        if re.search(r"\b(acquisizione|fusione|negoziato|ansaldo|industria|megawatt|batterie)\b", text):
            return "Segnala operazioni industriali ed energetiche strategiche per competitività e filiere produttive in Italia."
        return "Indicatore macroeconomico rilevante per leggere l'andamento di mercati, politica fiscale e imprese."

    if cat == "attualita":
        if re.search(r"\b(israele|hamas|gaza|hezbollah|libano|yemen|houthi|riad)\b", text):
            return "L'escalation in Medio Oriente incide su stabilità regionale, rotte commerciali e diplomazia internazionale."
        if re.search(r"\b(ucraina|russia|polonia|drone|nato|armi|decreto)\b", text):
            return "Riguarda direttamente la sicurezza europea, il posizionamento dell'Italia e il sostegno militare a Kiev."
        if re.search(r"\b(cuba|usa|pechino|cina|davos|multilateral)\b", text):
            return "Segnala tensioni o riallineamenti geopolitici tra grandi potenze con ricadute su commercio e sicurezza."
        return "Tra i fatti di maggiore rilievo selezionati dalle agenzie primarie per comprendere il quadro del giorno."

    if cat == "xbox":
        if re.search(r"\b(game pass|abbonament|cannibal)\b", text):
            return "Chiave per capire la sostenibilità economica di Game Pass e l'impatto sulle strategie dei publisher su Xbox."
        if re.search(r"\b(quick resume|handheld|windows|pc|launcher|console|xllama)\b", text):
            return "Mostra l'evoluzione tecnica tra ecosistema console Xbox, PC gaming e nuovi utilizzi dell'hardware."
        if re.search(r"\b(2027|uscite|giochi|esclusiv|catalogo)\b", text):
            return "Aiuta a inquadrare la roadmap dei prossimi titoli principali e delle esclusive in arrivo nell'ecosistema Xbox."
        return "Aggiornamento rilevante su titoli, funzionalità o strumenti dedicati alla piattaforma Xbox."

    return "Selezionata per rilevanza editoriale tra le fonti preferite della categoria."


def _enhance_with_gemini_if_configured(curated_by_cat: dict[str, list[dict[str, Any]]]) -> bool:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return False

    flat_items = [it for items in curated_by_cat.values() for it in items]
    if not flat_items:
        return False

    compact_input = [
        {
            "idx": idx,
            "category": it["category"],
            "source": it["source_name"],
            "title": it["title_raw"],
            "excerpt": (it.get("full_text_raw") or it.get("description_raw") or "")[:1600],
            "ot": it.get("ot"),
        }
        for idx, it in enumerate(flat_items)
    ]

    prompt = (
        "Sei un caporedattore italiano rigoroso. Per ogni articolo nell'array JSON fornito, produci un oggetto JSON "
        "con: idx (intero), title_it (titolo chiaro e naturale in italiano, senza clickbait), "
        "summary_it (riassunto fedele di 2-3 frasi in italiano), why_it_matters (1 frase concisa su perché è importante), "
        "key_points (array di 3-4 punti chiave sintetici in italiano basati SOLO sul testo fornito), "
        "mitigations_it (solo per ot_ics o cybersecurity se ci sono mitigazioni nel testo/campo ot, altrimenti null). "
        "REGOLA ASSOLUTA: usa SOLO fatti realmente presenti nei dati forniti. NON inventare dettagli, numeri, CVE, prodotti o link. "
        "Rispondi ESCLUSIVAMENTE con un array JSON valido.\n\n"
        + json.dumps(compact_input, ensure_ascii=False)
    )

    try:
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"gemini-2.5-flash:generateContent?key={urllib.parse.quote(api_key)}"
        )
        body = json.dumps(
            {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            method="POST",
        )
        resp_data = json.loads(urllib.request.urlopen(req, timeout=35).read().decode("utf-8"))
        text_out = resp_data["candidates"][0]["content"]["parts"][0]["text"]
        refined = json.loads(text_out)
        if not isinstance(refined, list):
            return False
        by_idx = {int(r["idx"]): r for r in refined if isinstance(r, dict) and "idx" in r}
        for idx, it in enumerate(flat_items):
            r = by_idx.get(idx)
            if not r:
                continue
            if r.get("title_it"):
                it["title"] = str(r["title_it"]).strip()
            if r.get("summary_it"):
                it["summary"] = str(r["summary_it"]).strip()
            if r.get("why_it_matters"):
                it["why_it_matters"] = str(r["why_it_matters"]).strip()
            if isinstance(r.get("key_points"), list) and r["key_points"]:
                it["key_points"] = [str(x).strip() for x in r["key_points"] if str(x).strip()][:5]
            if it.get("ot") and r.get("mitigations_it"):
                it["ot"]["mitigations"] = str(r["mitigations_it"]).strip()
        return True
    except Exception as exc:
        logger.warning("Optional Gemini enhancement skipped: %s", exc)
        return False


def _finalize_item(
    item: dict[str, Any], now: datetime, extended_72h: bool, store: EncryptedStateStore
) -> dict[str, Any]:
    lang = item.get("lang", "en")
    title_raw = item["title"]
    desc_raw = item.get("description", "")
    raw_paras = [p.strip() for p in (item.get("paragraphs") or []) if p and p.strip()][:9]

    title_it = translate_to_italian(title_raw, lang, store)
    detail_paragraphs = translate_paragraphs_to_italian(raw_paras, lang, store)

    # Use translated paragraphs for summary if available (cleaner, avoids [...] RSS truncation).
    if detail_paragraphs:
        desc_it = " ".join(detail_paragraphs[:2])
    else:
        desc_it = translate_to_italian(desc_raw, lang, store) if desc_raw else ""

    ot_clean = None
    if item.get("ot"):
        ot_raw = dict(item["ot"])
        mit_list_raw = [m for m in (ot_raw.get("mitigations_list") or []) if m]
        if not mit_list_raw and ot_raw.get("mitigations"):
            mit_list_raw = [ot_raw["mitigations"]]
        mit_list_it = translate_paragraphs_to_italian(mit_list_raw, lang, store) if mit_list_raw else []
        mit_it = mit_list_it[0] if mit_list_it else None

        cve_details_raw = ot_raw.get("cve_details") or []
        cve_descs_raw = [c.get("description") or "" for c in cve_details_raw]
        cve_descs_it = (
            translate_paragraphs_to_italian(cve_descs_raw, "en", store)
            if any(cve_descs_raw)
            else [""] * len(cve_details_raw)
        )
        cve_details_clean = []
        for c_obj, c_desc_it in zip(cve_details_raw, cve_descs_it):
            cve_details_clean.append(
                {
                    "cve": c_obj["cve"],
                    "description": c_desc_it or None,
                    "cvss_score": c_obj.get("cvss_score"),
                    "cvss_severity": c_obj.get("cvss_severity"),
                }
            )

        ot_raw["mitigations_it"] = mit_it
        ot_clean = {
            "advisory_id": ot_raw.get("advisory_id"),
            "vendors": ot_raw.get("vendors") or [],
            "products": ot_raw.get("products") or [],
            "cves": ot_raw.get("cves") or [],
            "cvss_score": ot_raw.get("cvss_score"),
            "cvss_severity": ot_raw.get("cvss_severity"),
            "cvss_vector": ot_raw.get("cvss_vector"),
            "cvss_summary_it": describe_cvss_vector_it(ot_raw.get("cvss_vector")),
            "mitigations": mit_it,
            "mitigations_list": mit_list_it,
            "kev": bool(ot_raw.get("kev")),
            "kev_due_date": ot_raw.get("kev_due_date"),
            "ransomware_use": ot_raw.get("ransomware_use"),
            "cve_details": cve_details_clean,
        }
        item["ot"] = ot_raw

    summary_it = _build_grounded_summary_it(item, title_it, desc_it)
    why_it = _build_grounded_why_it_matters(item, title_it, summary_it)

    if not detail_paragraphs and summary_it:
        detail_paragraphs = [summary_it]

    key_points = _extract_key_points(detail_paragraphs, summary_it, max_points=4)
    total_words = sum(len(p.split()) for p in detail_paragraphs)
    reading_minutes = max(1, math.ceil(total_words / 185)) if total_words >= 70 else 1
    is_excerpt_only = len(detail_paragraphs) <= 1 and total_words < 85

    dt = parse_datetime_utc(item["published_at"]) or now
    age_hours = max(0.0, (now - dt).total_seconds() / 3600.0)

    return {
        "id": hashlib.sha1(f"{item['category']}:{_canonical_url(item['url'])}".encode()).hexdigest()[:12],
        "category": item["category"],
        "title": title_it,
        "title_raw": title_raw,
        "description_raw": desc_raw,
        "full_text_raw": " ".join(raw_paras[:5]),
        "author": item.get("author"),
        "summary": summary_it,
        "why_it_matters": why_it,
        "key_points": key_points,
        "detail_paragraphs": detail_paragraphs,
        "reading_minutes": reading_minutes,
        "is_excerpt_only": is_excerpt_only,
        "source_name": item["source_name"],
        "url": item["url"],
        "published_at": dt.isoformat(),
        "age_hours": round(age_hours, 1),
        "extended_72h": extended_72h or age_hours > PRIMARY_WINDOW_HOURS,
        "extended_7d": age_hours > FALLBACK_WINDOW_HOURS,
        "from_cache_fallback": bool(item.get("from_cache_fallback")),
        "importance_score": item.get("importance_score", 0.0),
        "corroboration_count": int(item.get("corroboration_count", 1)),
        "ot": ot_clean,
    }


def build_briefing(store: EncryptedStateStore) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    raw_items, fetch_stats = fetch_all_sources(store)

    candidates_by_cat: dict[str, list[dict[str, Any]]] = {c["id"]: [] for c in CATEGORIES}
    fallback_reserve_by_cat: dict[str, list[dict[str, Any]]] = {c["id"]: [] for c in CATEGORIES}

    for item in raw_items:
        cat = item.get("category")
        if cat not in candidates_by_cat or not _passes_filters(item):
            continue
        dt = parse_datetime_utc(item.get("published_at"))
        if not dt:
            continue
        age_hours = (now - dt).total_seconds() / 3600.0
        if age_hours < -2.0:
            continue
        item["age_hours"] = max(0.0, age_hours)
        max_window = OT_FALLBACK_WINDOW_HOURS if cat == "ot_ics" else FALLBACK_WINDOW_HOURS
        if age_hours <= max_window:
            candidates_by_cat[cat].append(item)
        elif item.get("from_cache_fallback"):
            fallback_reserve_by_cat[cat].append(item)

    sec_candidates = candidates_by_cat["ot_ics"] + candidates_by_cat["cybersecurity"]
    with ThreadPoolExecutor(max_workers=6) as pool:
        sec_metas = list(pool.map(lambda it: extract_and_enrich_ot(it, store), sec_candidates))
    for item, meta in zip(sec_candidates, sec_metas):
        item["ot"] = meta

    selected_by_cat: dict[str, list[dict[str, Any]]] = {}
    window_by_cat: dict[str, int] = {}
    used_global_urls: set[str] = set()
    used_global_items: list[dict[str, Any]] = []

    for cat_id in ["ot_ics", "cybersecurity", "ia", "xbox", "finanza", "informatica", "attualita"]:
        pool_items = candidates_by_cat[cat_id] or fallback_reserve_by_cat[cat_id]
        pool_items.sort(
            key=lambda x: (
                0 if not x.get("is_gnews") else 1,
                -float(x.get("source_priority", 80)),
                -len(x.get("description", "")),
                x.get("age_hours", 999.0),
            )
        )

        deduped: list[dict[str, Any]] = []
        for item in pool_items:
            canon = _canonical_url(item["url"])
            if canon in used_global_urls or any(_are_duplicates(g, item) for g in used_global_items):
                continue
            dup_target = next((e for e in deduped if _are_duplicates(e, item)), None)
            if dup_target is not None:
                dup_target["corroboration_count"] = int(dup_target.get("corroboration_count", 1)) + 1
                if cat_id in ("ot_ics", "cybersecurity") and item.get("ot") and not dup_target.get("ot"):
                    dup_target["ot"] = item["ot"]
            else:
                item["corroboration_count"] = 1
                deduped.append(item)

        for it in deduped:
            it["importance_score"] = _compute_importance(it, it.get("age_hours", 72.0))

        within_24 = sorted(
            [x for x in deduped if x["age_hours"] <= PRIMARY_WINDOW_HOURS],
            key=lambda x: (-x["importance_score"], x["age_hours"]),
        )
        within_72_only = sorted(
            [x for x in deduped if PRIMARY_WINDOW_HOURS < x["age_hours"] <= FALLBACK_WINDOW_HOURS],
            key=lambda x: (-x["importance_score"], x["age_hours"]),
        )
        within_7d_only = sorted(
            [x for x in deduped if x["age_hours"] > FALLBACK_WINDOW_HOURS],
            key=lambda x: (-x["importance_score"], x["age_hours"]),
        )

        chosen = within_24[:ITEMS_PER_CATEGORY]
        window_used = PRIMARY_WINDOW_HOURS
        if len(chosen) < ITEMS_PER_CATEGORY and within_72_only:
            chosen.extend(within_72_only[: ITEMS_PER_CATEGORY - len(chosen)])
            window_used = FALLBACK_WINDOW_HOURS
        if cat_id == "ot_ics" and len(chosen) < ITEMS_PER_CATEGORY and within_7d_only:
            chosen.extend(within_7d_only[: ITEMS_PER_CATEGORY - len(chosen)])
            window_used = OT_FALLBACK_WINDOW_HOURS

        chosen.sort(key=lambda x: (-x["importance_score"], x["age_hours"]))
        for it in chosen:
            used_global_urls.add(_canonical_url(it["url"]))
            used_global_items.append(it)

        selected_by_cat[cat_id] = chosen
        window_by_cat[cat_id] = window_used

    # Deep-fetch multi-paragraph content & real CVEs for the ~32 selected items only.
    flat_selected = [it for items in selected_by_cat.values() for it in items]
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(enrich_direct_article_page, flat_selected))

    for sec_cat in ("ot_ics", "cybersecurity"):
        if selected_by_cat.get(sec_cat):
            with ThreadPoolExecutor(max_workers=5) as pool:
                enriched_ot = list(pool.map(lambda it: extract_and_enrich_ot(it, store), selected_by_cat[sec_cat]))
            for it, meta in zip(selected_by_cat[sec_cat], enriched_ot):
                it["ot"] = meta
                it["importance_score"] = _compute_importance(it, it.get("age_hours", 72.0))
            selected_by_cat[sec_cat].sort(key=lambda x: (-x["importance_score"], x["age_hours"]))

    curated_by_cat: dict[str, list[dict[str, Any]]] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {}
        for cat in CATEGORIES:
            cid = cat["id"]
            is_ext = window_by_cat.get(cid, 24) > 24
            future_map[cid] = [
                pool.submit(_finalize_item, it, now, is_ext and it["age_hours"] > PRIMARY_WINDOW_HOURS, store)
                for it in selected_by_cat.get(cid, [])
            ]
        for cid, futs in future_map.items():
            curated_by_cat[cid] = [f.result() for f in futs]

    ai_enhanced = _enhance_with_gemini_if_configured(curated_by_cat)
    for items in curated_by_cat.values():
        for it in items:
            it.pop("title_raw", None)
            it.pop("description_raw", None)
            it.pop("full_text_raw", None)

    all_curated = [it for items in curated_by_cat.values() for it in items]
    all_curated.sort(key=lambda x: (-x["importance_score"], x["age_hours"]))
    fresh_for_top = [it for it in all_curated if it["age_hours"] <= FALLBACK_WINDOW_HOURS] or all_curated

    top_stories: list[dict[str, Any]] = []
    seen_top_cats: set[str] = set()
    for it in fresh_for_top:
        if len(top_stories) >= TOP_STORIES_COUNT:
            break
        if it["category"] not in seen_top_cats:
            top_stories.append(it)
            seen_top_cats.add(it["category"])
    if len(top_stories) < TOP_STORIES_COUNT:
        top_ids = {t["id"] for t in top_stories}
        for it in all_curated:
            if len(top_stories) >= TOP_STORIES_COUNT:
                break
            if it["id"] not in top_ids:
                top_stories.append(it)
                top_ids.add(it["id"])

    categories_payload = [
        {
            **cat,
            "window_hours": window_by_cat.get(cat["id"], PRIMARY_WINDOW_HOURS),
            "count": len(curated_by_cat.get(cat["id"], [])),
            "items": curated_by_cat.get(cat["id"], []),
        }
        for cat in CATEGORIES
    ]

    return {
        "updated_at": utc_now_iso(),
        "refresh_interval_minutes": REFRESH_CADENCE_MINUTES,
        "ai_enhanced": ai_enhanced,
        "fetch_stats": fetch_stats,
        "top_stories": top_stories,
        "categories": categories_payload,
        "source_statuses": store.get_source_statuses(),
    }
