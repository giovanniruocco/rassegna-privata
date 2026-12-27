"""Categories (7 total: Informatica, Cybersecurity OT/ICS, Cybersecurity, IA, Finanza, Attualità, Xbox) and preferred sources."""

from __future__ import annotations

from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
DATA_DIR = REPO_ROOT / "data"
OUTPUT_BRIEFING_PATH = DOCS_DIR / "briefing.enc.json"
STATE_CACHE_PATH = DATA_DIR / "state.enc.json"

ITEMS_PER_CATEGORY = 5
TOP_STORIES_COUNT = 3
PRIMARY_WINDOW_HOURS = 24
FALLBACK_WINDOW_HOURS = 72
HTTP_TIMEOUT_SECONDS = 12
REFRESH_CADENCE_MINUTES = 30

USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)

CATEGORIES: list[dict[str, Any]] = [
    {"id": "informatica", "name": "Informatica", "short_name": "Informatica", "accent": "blue", "order": 1},
    {"id": "ot_ics", "name": "Cybersecurity OT/ICS", "short_name": "OT / ICS", "accent": "red", "order": 2},
    {"id": "cybersecurity", "name": "Cybersecurity", "short_name": "Cyber", "accent": "cyan", "order": 3},
    {"id": "ia", "name": "Intelligenza artificiale", "short_name": "IA", "accent": "emerald", "order": 4},
    {"id": "finanza", "name": "Finanza", "short_name": "Finanza", "accent": "amber", "order": 5},
    {"id": "attualita", "name": "Attualità", "short_name": "Attualità", "accent": "slate", "order": 6},
    {"id": "xbox", "name": "Xbox", "short_name": "Xbox", "accent": "xbox", "order": 7},
]

SOURCES: list[dict[str, Any]] = [
    # 1. INFORMATICA
    {
        "id": "ars_technica_tech",
        "category": "informatica",
        "name": "Ars Technica",
        "type": "rss",
        "url": "https://feeds.arstechnica.com/arstechnica/technology-lab",
        "lang": "en",
        "priority": 108,
        "topic_filter": "tech",
    },
    {
        "id": "ars_technica",
        "category": "informatica",
        "name": "Ars Technica",
        "type": "rss",
        "url": "https://feeds.arstechnica.com/arstechnica/index",
        "lang": "en",
        "priority": 102,
        "topic_filter": "tech",
    },
    {
        "id": "the_verge_tech",
        "category": "informatica",
        "name": "The Verge",
        "type": "rss",
        "url": "https://www.theverge.com/rss/tech/index.xml",
        "lang": "en",
        "priority": 105,
        "topic_filter": "tech",
    },
    {
        "id": "the_verge",
        "category": "informatica",
        "name": "The Verge",
        "type": "rss",
        "url": "https://www.theverge.com/rss/index.xml",
        "lang": "en",
        "priority": 98,
        "topic_filter": "tech",
    },
    {
        "id": "ansa_tecnologia",
        "category": "informatica",
        "name": "ANSA Tecnologia",
        "type": "rss",
        "url": "https://www.ansa.it/sito/notizie/tecnologia/tecnologia_rss.xml",
        "lang": "it",
        "priority": 78,
        "topic_filter": "tech",
    },

    # 2. CYBERSECURITY OT/ICS (STRICTLY OT, ICS, SCADA, PLC, INDUSTRIAL & CRITICAL INFRASTRUCTURE ONLY)
    {
        "id": "cisa_csaf_ot",
        "category": "ot_ics",
        "name": "CISA ICS Advisories",
        "type": "cisa_csaf",
        "url": "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv",
        "lang": "en",
        "priority": 122,
    },
    {
        "id": "securityweek_ics",
        "category": "ot_ics",
        "name": "SecurityWeek ICS/OT",
        "type": "rss",
        "url": "https://www.securityweek.com/category/ics-ot/feed/",
        "lang": "en",
        "priority": 112,
    },
    {
        "id": "industrial_cyber",
        "category": "ot_ics",
        "name": "Industrial Cyber",
        "type": "rss",
        "url": "https://industrialcyber.co/feed/",
        "lang": "en",
        "priority": 106,
    },
    {
        "id": "cybersecurity360_ot",
        "category": "ot_ics",
        "name": "CyberSecurity360",
        "type": "rss",
        "url": "https://www.cybersecurity360.it/feed/",
        "lang": "it",
        "priority": 98,
        "topic_filter": "ot_strict",
    },
    {
        "id": "ot_vendors_strict_gnews",
        "category": "ot_ics",
        "name": "OT/ICS Advisories",
        "type": "gnews",
        "url": (
            "https://news.google.com/rss/search?"
            "q=(Siemens+OR+Rockwell+OR+Schneider+OR+Mitsubishi+OR+Honeywell+OR+Xona+OR+Dragos+OR+Claroty+OR+SCADA+OR+PLC)"
            "+(CVE+OR+vulnerability+OR+cyberattack+OR+ICS+OR+advisory+OR+authentication)+when:3d&hl=en-US&gl=US&ceid=US:en"
        ),
        "lang": "en",
        "priority": 96,
        "topic_filter": "ot_strict",
    },

    # 3. CYBERSECURITY (GENERALE: IT, CLOUD, ENTERPRISE, CVE, CISA KEV, CSIRT ITALIA)
    {
        "id": "cisa_kev",
        "category": "cybersecurity",
        "name": "CISA KEV",
        "type": "cisa_kev",
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "lang": "en",
        "priority": 114,
    },
    {
        "id": "securityweek_all",
        "category": "cybersecurity",
        "name": "SecurityWeek",
        "type": "rss",
        "url": "https://www.securityweek.com/feed/",
        "lang": "en",
        "priority": 108,
        "topic_filter": "cyber_general",
    },
    {
        "id": "the_hacker_news",
        "category": "cybersecurity",
        "name": "The Hacker News",
        "type": "rss",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "lang": "en",
        "priority": 108,
        "topic_filter": "cyber_general",
    },
    {
        "id": "security_affairs",
        "category": "cybersecurity",
        "name": "Security Affairs",
        "type": "rss",
        "url": "https://securityaffairs.com/feed",
        "lang": "en",
        "priority": 104,
        "topic_filter": "cyber_general",
    },
    {
        "id": "cybersecurity360_gen",
        "category": "cybersecurity",
        "name": "CyberSecurity360",
        "type": "rss",
        "url": "https://www.cybersecurity360.it/feed/",
        "lang": "it",
        "priority": 102,
        "topic_filter": "cyber_general",
    },
    {
        "id": "bleepingcomputer_gnews",
        "category": "cybersecurity",
        "name": "BleepingComputer",
        "type": "gnews",
        "url": "https://news.google.com/rss/search?q=site:bleepingcomputer.com/news/+when:3d&hl=en-US&gl=US&ceid=US:en",
        "lang": "en",
        "priority": 96,
        "topic_filter": "cyber_general",
    },
    {
        "id": "csirt_italia_gnews",
        "category": "cybersecurity",
        "name": "CSIRT Italia",
        "type": "gnews",
        "url": (
            "https://news.google.com/rss/search?"
            "q=(site:csirt.gov.it+OR+%22CSIRT+Italia%22+OR+(%22ACN%22+vulnerabilit%C3%A0))"
            "+when:3d&hl=it&gl=IT&ceid=IT:it"
        ),
        "lang": "it",
        "priority": 98,
        "topic_filter": "cyber_general",
    },

    # 4. INTELLIGENZA ARTIFICIALE
    {
        "id": "mit_tech_review_ai",
        "category": "ia",
        "name": "MIT Technology Review",
        "type": "rss",
        "url": "https://www.technologyreview.com/topic/artificial-intelligence/feed",
        "lang": "en",
        "priority": 110,
    },
    {
        "id": "openai_news",
        "category": "ia",
        "name": "OpenAI",
        "type": "rss",
        "url": "https://openai.com/news/rss.xml",
        "lang": "en",
        "priority": 112,
    },
    {
        "id": "google_deepmind",
        "category": "ia",
        "name": "Google DeepMind",
        "type": "rss",
        "url": "https://deepmind.google/blog/rss.xml",
        "lang": "en",
        "priority": 112,
    },
    {
        "id": "google_ai_blog",
        "category": "ia",
        "name": "Google AI",
        "type": "rss",
        "url": "https://blog.google/technology/ai/rss/",
        "lang": "en",
        "priority": 106,
    },
    {
        "id": "huggingface_blog",
        "category": "ia",
        "name": "Hugging Face",
        "type": "rss",
        "url": "https://huggingface.co/blog/feed.xml",
        "lang": "en",
        "priority": 102,
    },
    {
        "id": "the_verge_ai",
        "category": "ia",
        "name": "The Verge",
        "type": "rss",
        "url": "https://www.theverge.com/rss/ai-artificial-intelligence/index.xml",
        "lang": "en",
        "priority": 94,
        "topic_filter": "ai",
    },
    {
        "id": "ai_labs_gnews",
        "category": "ia",
        "name": "Laboratori IA",
        "type": "gnews",
        "url": (
            "https://news.google.com/rss/search?"
            "q=(OpenAI+OR+Anthropic+OR+DeepMind+OR+Gemini+OR+Claude+OR+%22artificial+intelligence%22)"
            "+(site:technologyreview.com+OR+site:reuters.com+OR+site:arstechnica.com+OR+site:anthropic.com)"
            "+when:3d&hl=en-US&gl=US&ceid=US:en"
        ),
        "lang": "en",
        "priority": 88,
        "topic_filter": "ai",
    },

    # 5. FINANZA
    {
        "id": "sole24ore_finanza",
        "category": "finanza",
        "name": "Il Sole 24 Ore",
        "type": "rss",
        "url": "https://www.ilsole24ore.com/rss/finanza.xml",
        "lang": "it",
        "priority": 110,
        "topic_filter": "finance",
    },
    {
        "id": "sole24ore_economia",
        "category": "finanza",
        "name": "Il Sole 24 Ore",
        "type": "rss",
        "url": "https://www.ilsole24ore.com/rss/economia.xml",
        "lang": "it",
        "priority": 102,
        "topic_filter": "finance",
    },
    {
        "id": "reuters_finance_gnews",
        "category": "finanza",
        "name": "Reuters",
        "type": "gnews",
        "url": (
            "https://news.google.com/rss/search?"
            "q=site:reuters.com+(markets+OR+stocks+OR+economy+OR+inflation+OR+banks+OR+Fed+OR+ECB+OR+BOJ+OR+GDP+OR+earnings+OR+tariffs)"
            "+when:3d&hl=en-US&gl=US&ceid=US:en"
        ),
        "lang": "en",
        "priority": 104,
        "topic_filter": "finance",
    },
    {
        "id": "sole24ore_gnews",
        "category": "finanza",
        "name": "Il Sole 24 Ore",
        "type": "gnews",
        "url": (
            "https://news.google.com/rss/search?"
            "q=site:ilsole24ore.com+(borsa+OR+mercati+OR+banche+OR+BCE+OR+Fed+OR+inflazione+OR+Wall+Street+OR+spread+OR+PIL)"
            "+when:3d&hl=it&gl=IT&ceid=IT:it"
        ),
        "lang": "it",
        "priority": 96,
        "topic_filter": "finance",
    },
    {
        "id": "ansa_economia",
        "category": "finanza",
        "name": "ANSA Economia",
        "type": "rss",
        "url": "https://www.ansa.it/sito/notizie/economia/economia_rss.xml",
        "lang": "it",
        "priority": 86,
        "topic_filter": "finance",
    },

    # 6. ATTUALITÀ (ITALIA E MONDO)
    {
        "id": "ansa_home",
        "category": "attualita",
        "name": "ANSA",
        "type": "rss",
        "url": "https://www.ansa.it/sito/ansait_rss.xml",
        "lang": "it",
        "priority": 108,
        "topic_filter": "news",
    },
    {
        "id": "ansa_mondo",
        "category": "attualita",
        "name": "ANSA",
        "type": "rss",
        "url": "https://www.ansa.it/sito/notizie/mondo/mondo_rss.xml",
        "lang": "it",
        "priority": 106,
        "topic_filter": "news",
    },
    {
        "id": "ansa_politica",
        "category": "attualita",
        "name": "ANSA",
        "type": "rss",
        "url": "https://www.ansa.it/sito/notizie/politica/politica_rss.xml",
        "lang": "it",
        "priority": 98,
        "topic_filter": "news",
    },
    {
        "id": "reuters_world_gnews",
        "category": "attualita",
        "name": "Reuters",
        "type": "gnews",
        "url": "https://news.google.com/rss/search?q=site:reuters.com/world+when:3d&hl=en-US&gl=US&ceid=US:en",
        "lang": "en",
        "priority": 102,
        "topic_filter": "news",
    },

    # 7. XBOX
    {
        "id": "xbox_wire",
        "category": "xbox",
        "name": "Xbox Wire",
        "type": "rss",
        "url": "https://news.xbox.com/en-us/feed/",
        "lang": "en",
        "priority": 115,
    },
    {
        "id": "windows_central",
        "category": "xbox",
        "name": "Windows Central",
        "type": "rss",
        "url": "https://www.windowscentral.com/rss.xml",
        "lang": "en",
        "priority": 102,
        "topic_filter": "xbox",
    },
]
