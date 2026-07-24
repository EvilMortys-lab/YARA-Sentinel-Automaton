"""Stage 2: turn quarantined samples into draft YARA rules using yarGen.

yarGen (Neo23x0/yarGen) is vendored as a git checkout under work/yargen/src
(see scripts/setup_yargen.py). This module:
  1. Decrypts each sample's zip into an ephemeral temp directory
  2. Runs yarGen against that directory
  3. Immediately wipes the decrypted binary (never left on disk beyond the run)
  4. Collects the resulting .yar rule text
"""
from __future__ import annotations

import logging
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pyzipper

from .collector import SampleRecord, ZIP_PASSWORD
from .config import YARGEN_DIR

log = logging.getLogger("sentinel.generator")

YARGEN_SRC_DIR = YARGEN_DIR / "src"
YARGEN_SCRIPT = YARGEN_SRC_DIR / "yarGen.py"


@dataclass
class GeneratedRule:
    sample: SampleRecord
    rule_text: str
    rule_path: Path


class YarGenNotInstalled(RuntimeError):
    pass


def _ensure_yargen_available() -> None:
    if not YARGEN_SCRIPT.exists():
        raise YarGenNotInstalled(
            "yarGen is not set up. Run: python scripts/setup_yargen.py"
        )


def _decrypt_sample(zip_path: Path, dest_dir: Path) -> Path:
    with pyzipper.AESZipFile(zip_path) as zf:
        zf.pwd = ZIP_PASSWORD
        names = zf.namelist()
        if not names:
            raise RuntimeError(f"Empty archive: {zip_path}")
        inner_name = names[0]
        zf.extract(inner_name, path=dest_dir, pwd=ZIP_PASSWORD)
        return dest_dir / inner_name


def generate_rule_for_sample(record: SampleRecord, author: str, reference: str) -> GeneratedRule | None:
    """Runs yarGen on a single sample in an isolated temp dir. Never executes the sample."""
    _ensure_yargen_available()
    if record.zip_path is None or not record.zip_path.exists():
        log.warning("No quarantined file for %s, skipping", record.sha256)
        return None

    with tempfile.TemporaryDirectory(prefix=f"sentinel_{record.sha256[:12]}_") as tmp:
        tmp_dir = Path(tmp)
        scan_dir = tmp_dir / "scan"
        scan_dir.mkdir()
        out_dir = tmp_dir / "out"
        out_dir.mkdir()

        try:
            _decrypt_sample(record.zip_path, scan_dir)
        except Exception as exc:  # noqa: BLE001
            log.error("Failed to decrypt %s: %s", record.sha256, exc)
            return None

        rule_file = out_dir / f"{record.sha256}.yar"
        identifier = record.signature or record.sha256[:12]

        cmd = [
            sys.executable,
            str(YARGEN_SCRIPT),
            "-m", str(scan_dir),
            "-o", str(rule_file),
            "-a", author,
            "-r", reference,
            "-p", identifier,
            "--nomagic",
        ]
        try:
            proc = subprocess.run(
                cmd, cwd=str(YARGEN_SRC_DIR), capture_output=True, text=True, timeout=600
            )
        finally:
            # scan_dir (containing the decrypted malware) is destroyed with the
            # TemporaryDirectory context manager regardless of outcome.
            pass

        if proc.returncode != 0:
            log.error("yarGen failed for %s: %s", record.sha256, proc.stderr[-2000:])
            return None

        if not rule_file.exists() or not rule_file.read_text(encoding="utf-8", errors="ignore").strip():
            log.warning("yarGen produced no usable rule for %s", record.sha256)
            return None

        rule_text = rule_file.read_text(encoding="utf-8", errors="ignore")
        return GeneratedRule(sample=record, rule_text=rule_text, rule_path=rule_file)


def generate_rules(
    records: list[SampleRecord],
    author: str = "YARA Sentinel Automaton",
    reference: str = "https://bazaar.abuse.ch/",
) -> list[GeneratedRule]:
    """Generates draft rules. Intentionally does NOT delete quarantined zips -
    qa.py needs them for the self-match check. Call cleanup_quarantine() once
    QA (and publish) are done with a given sample.
    """
    generated = []
    for record in records:
        result = generate_rule_for_sample(record, author, reference)
        if result:
            generated.append(result)
    return generated


def cleanup_quarantine(records: list[SampleRecord]) -> None:
    """Removes quarantined sample zips. Call this only after QA has finished
    with them (self-match check needs the original file)."""
    for record in records:
        if record.zip_path and record.zip_path.exists():
            record.zip_path.unlink(missing_ok=True)
