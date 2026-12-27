"""AES-256-GCM + PBKDF2-HMAC-SHA256 encryption and encrypted persistent state cache."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PBKDF2_ITERATIONS = 310_000
MAX_TRANSLATION_ENTRIES = 2500
MAX_CVE_ENTRIES = 350


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def encrypt_json(payload: Any, passphrase: str) -> dict[str, Any]:
    """Encrypt arbitrary JSON-serializable payload with AES-256-GCM compatible with browser Web Crypto API."""
    if not passphrase:
        raise ValueError("Passphrase cannot be empty.")
    salt = os.urandom(16)
    iv = os.urandom(12)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)
    return {
        "v": 1,
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256",
        "iter": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_json(envelope: dict[str, Any], passphrase: str) -> Any:
    """Decrypt an AES-256-GCM envelope created by encrypt_json."""
    salt = base64.b64decode(envelope["salt"])
    iv = base64.b64decode(envelope["iv"])
    ct = base64.b64decode(envelope["ct"])
    iterations = int(envelope.get("iter", PBKDF2_ITERATIONS))
    key = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )
    plaintext = AESGCM(key).decrypt(iv, ct, None)
    return json.loads(plaintext.decode("utf-8"))


class EncryptedStateStore:
    """Thread-safe in-memory state backed by an AES-256-GCM encrypted JSON file."""

    def __init__(self, state_path: Path, passphrase: str) -> None:
        self.state_path = state_path
        self.passphrase = passphrase
        self._lock = threading.RLock()
        self.sources: dict[str, dict[str, Any]] = {}
        self.translations: dict[str, dict[str, str]] = {}
        self.cves: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.state_path.exists():
            return
        try:
            envelope = json.loads(self.state_path.read_text(encoding="utf-8"))
            data = decrypt_json(envelope, self.passphrase)
            if isinstance(data, dict):
                self.sources = dict(data.get("sources") or {})
                self.translations = dict(data.get("translations") or {})
                self.cves = dict(data.get("cves") or {})
        except Exception:
            # If passphrase changed or file is fresh/corrupted, start with clean cache without crashing.
            self.sources = {}
            self.translations = {}
            self.cves = {}

    def save(self) -> None:
        with self._lock:
            # Bound cache sizes so git history stays tiny.
            if len(self.translations) > MAX_TRANSLATION_ENTRIES:
                ordered = sorted(
                    self.translations.items(),
                    key=lambda kv: kv[1].get("ts", ""),
                    reverse=True,
                )
                self.translations = dict(ordered[:MAX_TRANSLATION_ENTRIES])
            if len(self.cves) > MAX_CVE_ENTRIES:
                ordered_cves = sorted(
                    self.cves.items(),
                    key=lambda kv: kv[1].get("fetched_at", ""),
                    reverse=True,
                )
                self.cves = dict(ordered_cves[:MAX_CVE_ENTRIES])

            payload = {
                "updated_at": utc_now_iso(),
                "sources": self.sources,
                "translations": self.translations,
                "cves": self.cves,
            }
            envelope = encrypt_json(payload, self.passphrase)
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")

    def save_source_success(
        self, source_id: str, category: str, source_name: str, items: list[dict[str, Any]]
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            self.sources[source_id] = {
                "source_id": source_id,
                "category": category,
                "source_name": source_name,
                "status": "ok",
                "last_attempt_at": now,
                "last_success_at": now,
                "error_message": None,
                "items": items[:35],
            }

    def record_source_failure(
        self, source_id: str, category: str, source_name: str, error_message: str
    ) -> list[dict[str, Any]]:
        now = utc_now_iso()
        with self._lock:
            existing = self.sources.get(source_id)
            if existing and existing.get("items"):
                existing["status"] = "cached_fallback"
                existing["last_attempt_at"] = now
                existing["error_message"] = error_message[:220]
                return [dict(it) for it in existing["items"]]
            self.sources[source_id] = {
                "source_id": source_id,
                "category": category,
                "source_name": source_name,
                "status": "error",
                "last_attempt_at": now,
                "last_success_at": existing.get("last_success_at") if existing else None,
                "error_message": error_message[:220],
                "items": [],
            }
            return []

    def prune_sources(self, active_source_ids: set[str]) -> None:
        with self._lock:
            self.sources = {k: v for k, v in self.sources.items() if k in active_source_ids}

    def get_source_statuses(self) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for s in self.sources.values():
                out.append(
                    {
                        "source_id": s["source_id"],
                        "category": s["category"],
                        "source_name": s["source_name"],
                        "status": s["status"],
                        "last_attempt_at": s.get("last_attempt_at"),
                        "last_success_at": s.get("last_success_at"),
                        "error_message": s.get("error_message"),
                        "cached_count": len(s.get("items") or []),
                    }
                )
            out.sort(key=lambda x: (x["category"], x["source_name"], x["source_id"]))
            return out

    def get_translation(self, text_hash: str) -> str | None:
        with self._lock:
            entry = self.translations.get(text_hash)
            return entry.get("it") if entry else None

    def save_translation(self, text_hash: str, translated_text: str) -> None:
        with self._lock:
            self.translations[text_hash] = {"it": translated_text, "ts": utc_now_iso()}

    def get_cached_cve(self, cve_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self.cves.get(cve_id.upper())
            return dict(entry["payload"]) if entry else None

    def save_cached_cve(self, cve_id: str, payload: dict[str, Any]) -> None:
        with self._lock:
            self.cves[cve_id.upper()] = {"payload": payload, "fetched_at": utc_now_iso()}
