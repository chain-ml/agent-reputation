from __future__ import annotations

import os

from agent_rep import load_environment


def test_load_environment_reads_dotenv_file(tmp_path, monkeypatch) -> None:
    dotenv_path = tmp_path / ".env"
    dotenv_path.write_text("DATABASE_URL=postgresql://example.test/agent_rep\n")
    monkeypatch.delenv("DATABASE_URL", raising=False)

    loaded = load_environment(dotenv_path)

    assert loaded is True
    assert os.environ["DATABASE_URL"] == "postgresql://example.test/agent_rep"


def test_load_environment_does_not_override_existing_env(tmp_path, monkeypatch) -> None:
    dotenv_path = tmp_path / ".env"
    dotenv_path.write_text("DATABASE_URL=postgresql://from-dotenv/agent_rep\n")
    monkeypatch.setenv("DATABASE_URL", "postgresql://existing/agent_rep")

    load_environment(dotenv_path)

    assert os.environ["DATABASE_URL"] == "postgresql://existing/agent_rep"
