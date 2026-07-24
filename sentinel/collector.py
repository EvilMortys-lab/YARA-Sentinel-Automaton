"""Stage 1: pull fresh, family-attributed malware samples from MalwareBazaar.

Samples are downloaded as their original AES-encrypted zip (password "infected",
per abuse.ch convention) and kept quarantined on disk. Nothing here ever
executes a sample; extraction happens only inside generator.py, and only into
an ephemeral temp dir that is wiped immediately after string extraction.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

from .config import settings, QUARANTINE_DIR, STATE_DIR

log = logging.getLogger("sentinel.collector")

SEEN_HASHES_FILE = STATE_DIR / "seen_hashes.json"
ZIP_PASSWORD = b"infected"


@dataclass
class SampleRecord:
    sha256: str
    file_name: str
    file_type: str
    signature: str | None
    first_seen: str
    zip_path: Path | None = None

    @property
    def is_attributed(self) -> bool:
        return bool(self.signature)


def _load_seen() -> set[str]:
    if SEEN_HASHES_FILE.exists():
        return set(json.loads(SEEN_HASHES_FILE.read_text(encoding="utf-8")))
    return set()


def _save_seen(seen: set[str]) -> None:
    SEEN_HASHES_FILE.write_text(json.dumps(sorted(seen)), encoding="utf-8")


def _mb_post(data: dict[str, Any]) -> dict[str, Any]:
    settings.validate_for_collection()
    resp = requests.post(
        settings.mb_api_url,
        data=data,
        headers={"Auth-Key": settings.mb_auth_key},
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()


def fetch_recent_detections() -> list[SampleRecord]:
    """Query recent_detections (family-attributed samples only) within lookback window."""
    hours = max(1, min(settings.lookback_hours, 168))
    payload = _mb_post({"query": "recent_detections", "hours": hours})

    if payload.get("query_status") != "ok":
        log.warning("MalwareBazaar recent_detections returned status=%s", payload.get("query_status"))
        return []

    records = []
    for item in payload.get("data", []):
        records.append(
            SampleRecord(
                sha256=item["sha256_hash"],
                file_name=item.get("file_name", item["sha256_hash"]),
                file_type=item.get("file_type", "unknown"),
                signature=item.get("signature"),
                first_seen=item.get("first_seen", ""),
            )
        )
    return records


def filter_new_and_attributed(records: list[SampleRecord]) -> list[SampleRecord]:
    seen = _load_seen()
    out = []
    for r in records:
        if r.sha256 in seen:
            continue
        if settings.require_signature and not r.is_attributed:
            continue
        out.append(r)
        if len(out) >= settings.max_samples_per_run:
            break
    return out


def download_sample(record: SampleRecord) -> SampleRecord:
    """Download the encrypted sample zip into quarantine/. Does not extract."""
    resp = requests.post(
        settings.mb_api_url,
        data={"query": "get_file", "sha256_hash": record.sha256},
        headers={"Auth-Key": settings.mb_auth_key},
        timeout=60,
    )
    resp.raise_for_status()

    content_type = resp.headers.get("Content-Type", "")
    if "application/zip" not in content_type and not resp.content.startswith(b"PK"):
        # API returned a JSON error body instead of a zip
        try:
            err = resp.json()
        except ValueError:
            err = {"raw": resp.text[:200]}
        raise RuntimeError(f"Download failed for {record.sha256}: {err}")

    dest = QUARANTINE_DIR / f"{record.sha256}.zip"
    dest.write_bytes(resp.content)
    record.zip_path = dest
    log.info("Quarantined sample %s (%s, family=%s)", record.sha256, record.file_name, record.signature)
    return record


def mark_seen(records: list[SampleRecord]) -> None:
    seen = _load_seen()
    seen.update(r.sha256 for r in records)
    _save_seen(seen)


def collect() -> list[SampleRecord]:
    """Full collection step: fetch -> filter -> download. Returns downloaded records."""
    candidates = fetch_recent_detections()
    log.info("MalwareBazaar reported %d recent detections", len(candidates))

    new_records = filter_new_and_attributed(candidates)
    log.info("%d samples are new + family-attributed (cap=%d)", len(new_records), settings.max_samples_per_run)

    downloaded = []
    for record in new_records:
        try:
            downloaded.append(download_sample(record))
        except Exception as exc:  # noqa: BLE001 - one bad sample shouldn't kill the run
            log.error("Skipping %s: %s", record.sha256, exc)

    mark_seen(new_records)
    return downloaded
