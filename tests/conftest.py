"""Shared pytest configuration.

Every test runs with real network connections blocked. HTTP tests must use
respx mocks or recorded fixtures; an accidental live request fails loudly.
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = REPO_ROOT / "config" / "default.toml"


class NetworkBlockedError(RuntimeError):
    """Raised when a test tries to open a real network connection."""


def _blocked(*args: object, **kwargs: object) -> None:
    raise NetworkBlockedError("network access is disabled during tests")


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
