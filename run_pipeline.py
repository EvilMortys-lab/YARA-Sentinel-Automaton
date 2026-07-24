#!/usr/bin/env python3
"""YARA Sentinel Automaton - end-to-end pipeline entry point.

Stages:
  1. collect   - pull fresh, family-attributed samples from MalwareBazaar
  2. generate  - run yarGen to draft YARA rules from those samples
  3. qa        - syntax + self-match + false-positive gate
  4. publish   - open a PR with the surviving rules (never pushes to main directly)

Run with --dry-run to execute stages 1-3 and print a summary without publishing.
"""
from __future__ import annotations

import argparse
import logging
import sys

from sentinel import collector, generator, qa, publisher

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("sentinel.pipeline")


def main() -> int:
    parser = argparse.ArgumentParser(description="YARA Sentinel Automaton pipeline")
    parser.add_argument("--dry-run", action="store_true", help="Skip the publish stage")
    args = parser.parse_args()

    log.info("=== Stage 1: Collect ===")
    try:
        samples = collector.collect()
    except RuntimeError as exc:
        log.error(str(exc))
        return 1
    if not samples:
        log.info("No new attributed samples this run. Exiting.")
        return 0

    log.info("=== Stage 2: Generate ===")
    try:
        generated = generator.generate_rules(samples)
    except generator.YarGenNotInstalled as exc:
        log.error(str(exc))
        return 1
    if not generated:
        log.info("No rules were generated this run. Exiting.")
        return 0

    log.info("=== Stage 3: QA gate ===")
    passing, results = qa.run_qa_gate(generated)
    generator.cleanup_quarantine(samples)  # safe to wipe originals now that QA has run
    if not passing:
        log.info("No rules survived QA this run. Exiting.")
        return 0

    if args.dry_run:
        log.info("--dry-run set: skipping publish. %d rule(s) ready to publish:", len(passing))
        for item in passing:
            log.info("  - %s (%s)", item.sample.sha256, item.sample.signature)
        return 0

    log.info("=== Stage 4: Publish ===")
    try:
        pr_url = publisher.publish(passing)
    except RuntimeError as exc:
        log.error(str(exc))
        return 1
    if pr_url:
        log.info("Done. Pull request: %s", pr_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
