"""Agent Reputation System - aggregated skill safety signals."""

from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv

__version__ = "0.1.0"


def load_environment(dotenv_path: str | Path | None = None) -> bool:
    """Load environment variables from a local .env file when present."""
    if dotenv_path is None:
        dotenv_path = Path.cwd() / ".env"
    return load_dotenv(dotenv_path=dotenv_path, override=False)


load_environment()
