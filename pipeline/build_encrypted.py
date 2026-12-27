"""CLI entrypoint: build curated Italian briefing and write AES-256-GCM encrypted artifacts."""

from __future__ import annotations

import json
import logging
import os
import sys

from .config import OUTPUT_BRIEFING_PATH, STATE_CACHE_PATH
from .crypto_store import EncryptedStateStore, encrypt_json
from .curator import build_briefing

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("rassegna.build")


def main() -> int:
    passphrase = os.environ.get("BRIEFING_PASSPHRASE", "").strip()
    if not passphrase:
        logger.error("Missing BRIEFING_PASSPHRASE environment variable. Refusing to write unencrypted output.")
        return 1

    store = EncryptedStateStore(STATE_CACHE_PATH, passphrase)
    briefing = build_briefing(store)

    # Persist encrypted cache (source fallback, translations, CVE metadata).
    store.save()

    # Persist AES-256-GCM encrypted briefing served statically by GitHub Pages.
    envelope = encrypt_json(briefing, passphrase)
    OUTPUT_BRIEFING_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_BRIEFING_PATH.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")

    stats = briefing.get("fetch_stats", {})
    counts = {c["id"]: c["count"] for c in briefing.get("categories", [])}
    logger.info(
        "Encrypted briefing written: top=%d, counts=%s, ok_sources=%d, fallback_sources=%d, ai=%s",
        len(briefing.get("top_stories", [])),
        counts,
        stats.get("ok_sources", 0),
        stats.get("fallback_sources", 0),
        briefing.get("ai_enhanced", False),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
