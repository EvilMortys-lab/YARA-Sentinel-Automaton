"""Central configuration loaded from environment variables (.env supported)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
WORK_DIR = BASE_DIR / "work"
QUARANTINE_DIR = BASE_DIR / "quarantine"  # encrypted samples land here, never extracted to disk unprotected
STATE_DIR = BASE_DIR / ".state"
YARGEN_DIR = WORK_DIR / "yargen"
REPO_CLONE_DIR = WORK_DIR / "repo"
OUTPUT_RULES_DIR = WORK_DIR / "generated_rules"

for d in (WORK_DIR, QUARANTINE_DIR, STATE_DIR, YARGEN_DIR, OUTPUT_RULES_DIR):
    d.mkdir(parents=True, exist_ok=True)


def _bool_env(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    mb_auth_key: str = field(default_factory=lambda: os.getenv("MB_AUTH_KEY", ""))
    mb_api_url: str = "https://mb-api.abuse.ch/api/v1/"

    github_repo: str = field(default_factory=lambda: os.getenv("GITHUB_REPO", ""))
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))
    github_actor_name: str = field(default_factory=lambda: os.getenv("GITHUB_ACTOR_NAME", "yara-sentinel-bot"))
    github_actor_email: str = field(
        default_factory=lambda: os.getenv("GITHUB_ACTOR_EMAIL", "yara-sentinel-bot@users.noreply.github.com")
    )

    lookback_hours: int = field(default_factory=lambda: int(os.getenv("LOOKBACK_HOURS", "2")))
    max_samples_per_run: int = field(default_factory=lambda: int(os.getenv("MAX_SAMPLES_PER_RUN", "25")))
    require_signature: bool = field(default_factory=lambda: _bool_env("REQUIRE_SIGNATURE", True))

    def validate_for_collection(self) -> None:
        if not self.mb_auth_key:
            raise RuntimeError(
                "MB_AUTH_KEY is not set. Get a free key at https://auth.abuse.ch/ and put it in .env"
            )

    def validate_for_publish(self) -> None:
        if not self.github_repo or not self.github_token:
            raise RuntimeError("GITHUB_REPO and GITHUB_TOKEN must be set to publish rules.")


settings = Settings()
