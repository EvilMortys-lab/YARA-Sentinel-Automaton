"""Stage 3: quality gate for generated rules before anything gets published.

Three checks, all must pass:
  1. Syntax check    - rule compiles cleanly with yara-python
  2. Self-match check - rule actually matches the sample it was generated from
                        (sanity: yarGen can occasionally emit a rule with only
                        goodware-flagged strings that never matches anything)
  3. FP check         - rule does NOT match any file in a local goodware corpus
                        (work/goodware_corpus/). If the corpus dir is empty or
                        missing, this check is skipped with a loud warning
                        rather than silently passing.
"""
from __future__ import annotations

import logging
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yara

from .collector import ZIP_PASSWORD
from .generator import GeneratedRule, _decrypt_sample
from .config import WORK_DIR

log = logging.getLogger("sentinel.qa")

GOODWARE_CORPUS_DIR = WORK_DIR / "goodware_corpus"


@dataclass
class QAResult:
    generated: GeneratedRule
    passed: bool
    reason: str = ""


def _compile(rule_text: str) -> "yara.Rules | None":
    try:
        return yara.compile(source=rule_text)
    except yara.SyntaxError as exc:
        log.error("Syntax error in rule for %s: %s", "?", exc)
        return None


def check_syntax(item: GeneratedRule) -> QAResult:
    rules = _compile(item.rule_text)
    if rules is None:
        return QAResult(item, False, "syntax error")
    return QAResult(item, True)


def check_self_match(item: GeneratedRule) -> QAResult:
    rules = _compile(item.rule_text)
    if rules is None:
        return QAResult(item, False, "syntax error")

    if item.sample.zip_path is None or not item.sample.zip_path.exists():
        # Sample was already cleaned up; can't re-verify. Don't fail the rule
        # for that, but log it since it weakens confidence.
        log.warning("Sample zip gone for %s, skipping self-match re-check", item.sample.sha256)
        return QAResult(item, True, "self-match skipped (sample no longer available)")

    with tempfile.TemporaryDirectory(prefix=f"qa_{item.sample.sha256[:12]}_") as tmp:
        try:
            sample_path = _decrypt_sample(item.sample.zip_path, Path(tmp))
        except Exception as exc:  # noqa: BLE001
            return QAResult(item, False, f"could not decrypt sample for self-match: {exc}")

        matches = rules.match(str(sample_path))
        if not matches:
            return QAResult(item, False, "rule does not match its own source sample")

    return QAResult(item, True)


def check_false_positives(item: GeneratedRule) -> QAResult:
    rules = _compile(item.rule_text)
    if rules is None:
        return QAResult(item, False, "syntax error")

    if not GOODWARE_CORPUS_DIR.exists() or not any(GOODWARE_CORPUS_DIR.iterdir()):
        log.warning(
            "Goodware corpus (%s) is empty - FP check SKIPPED for %s. "
            "Populate it with clean binaries for real FP screening.",
            GOODWARE_CORPUS_DIR, item.sample.sha256,
        )
        return QAResult(item, True, "fp check skipped (no corpus)")

    for path in GOODWARE_CORPUS_DIR.rglob("*"):
        if not path.is_file():
            continue
        try:
            if rules.match(str(path)):
                return QAResult(item, False, f"false positive on goodware file {path.name}")
        except yara.Error as exc:
            log.debug("yara match error on %s: %s", path, exc)
    return QAResult(item, True)


def run_qa_gate(items: list[GeneratedRule]) -> tuple[list[GeneratedRule], list[QAResult]]:
    """Runs all checks. Returns (passing rules, all results including failures)."""
    passing: list[GeneratedRule] = []
    all_results: list[QAResult] = []

    for item in items:
        for check in (check_syntax, check_self_match, check_false_positives):
            result = check(item)
            all_results.append(result)
            if not result.passed:
                log.warning("REJECTED rule for %s: %s", item.sample.sha256, result.reason)
                break
        else:
            passing.append(item)

    log.info("QA gate: %d/%d rules passed", len(passing), len(items))
    return passing, all_results
