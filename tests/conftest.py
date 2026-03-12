"""Shared pytest configuration and fixtures."""

from __future__ import annotations

import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "e2e: end-to-end tests requiring a real Postgres database")


def pytest_collection_modifyitems(config, items):
    """Skip e2e tests unless --run-e2e is passed or E2E marker is explicitly selected."""
    run_e2e = config.getoption("-m", default="") == "e2e" or config.getoption(
        "--run-e2e", default=False
    )
    if not run_e2e:
        skip_e2e = pytest.mark.skip(reason="need --run-e2e or -m e2e to run")
        for item in items:
            if "e2e" in item.keywords:
                item.add_marker(skip_e2e)


def pytest_addoption(parser):
    parser.addoption("--run-e2e", action="store_true", default=False, help="run e2e tests")
