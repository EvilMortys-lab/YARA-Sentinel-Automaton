#!/usr/bin/env python3
"""One-time setup: vendor yarGen and download its goodware string/opcode DBs.

Usage:
    python scripts/setup_yargen.py

This clones Neo23x0/yarGen into work/yargen/src and runs its --update step,
which downloads the built-in goodware databases (~900MB). Only needs to be
run once (or whenever you want to refresh the databases).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinel.config import YARGEN_DIR  # noqa: E402

YARGEN_SRC_DIR = YARGEN_DIR / "src"
YARGEN_REPO_URL = "https://github.com/Neo23x0/yarGen.git"


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print(f"$ {' '.join(cmd)}")
    subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=True)


def main() -> None:
    if not YARGEN_SRC_DIR.exists():
        run(["git", "clone", "--depth", "1", YARGEN_REPO_URL, str(YARGEN_SRC_DIR)])
    else:
        print(f"yarGen already present at {YARGEN_SRC_DIR}, skipping clone.")

    run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], cwd=YARGEN_SRC_DIR)

    dbs_dir = YARGEN_SRC_DIR / "dbs"
    if dbs_dir.exists() and any(dbs_dir.glob("*.db")):
        print("Goodware databases already downloaded, skipping --update.")
    else:
        print("Downloading yarGen goodware databases (~900MB, this takes a while)...")
        run([sys.executable, "yarGen.py", "--update"], cwd=YARGEN_SRC_DIR)

    print("\nyarGen setup complete.")
    print(f"  Source: {YARGEN_SRC_DIR}")
    print(f"  Databases: {dbs_dir}")


if __name__ == "__main__":
    main()
