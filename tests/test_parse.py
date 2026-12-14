"""Tests for the requirements parser (src/trustgate/parse.py)."""

from __future__ import annotations

import pytest

from trustgate.exceptions import InputError
from trustgate.parse import normalise_name

# --- Step 1: name normalisation (PEP 503) -----------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("requests", "requests"),
        ("Requests", "requests"),
        ("REQUESTS", "requests"),
        ("Flask_SQLAlchemy", "flask-sqlalchemy"),
        ("ruamel.yaml", "ruamel-yaml"),
        ("zope..interface", "zope-interface"),
        ("a-_.-b", "a-b"),
        ("Django_REST.framework", "django-rest-framework"),
        ("pkg1", "pkg1"),
    ],
)
def test_normalise_name(raw: str, expected: str) -> None:
    assert normalise_name(raw) == expected


@pytest.mark.parametrize("raw", ["Requests", "Flask_SQLAlchemy", "ruamel.yaml", "a-_.-b"])
def test_normalise_name_is_idempotent(raw: str) -> None:
    once = normalise_name(raw)
    assert normalise_name(once) == once


def test_spellings_of_the_same_project_compare_equal() -> None:
    assert normalise_name("Flask_SQLAlchemy") == normalise_name("flask-sqlalchemy")


@pytest.mark.parametrize("raw", ["", "-leading", "trailing-", "has space", "../etc", "é", "a/b"])
def test_invalid_names_are_rejected(raw: str) -> None:
    with pytest.raises(InputError):
        normalise_name(raw)


def test_invalid_name_error_reports_line_number() -> None:
    with pytest.raises(InputError, match=r"^line 12:") as info:
        normalise_name("../etc", line_number=12)
    assert info.value.line_number == 12
