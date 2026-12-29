"""Shared fixtures: generated PEM certificates and a reference 'now'."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from certaudit.fixtures import build_cert

NOW = datetime(2026, 6, 1, tzinfo=UTC)


@pytest.fixture
def healthy_pem() -> bytes:
    return build_cert(cn="good.example.test", sans=("good.example.test", "www.good.example.test"), days_after=90)


@pytest.fixture
def pem_file(tmp_path: Path) -> Path:
    p = tmp_path / "certs.pem"
    data = build_cert(cn="good.example.test", days_after=90)
    data += build_cert(cn="stale.example.test", days_after=800)
    p.write_bytes(data)
    return p
