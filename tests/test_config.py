"""Tests for configuration loading and validation."""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path
from typing import Any

import pytest

from conftest import DEFAULT_CONFIG
from trustgate.config import RULE_SPECS, load_config, parse_config
from trustgate.exceptions import ConfigError, ExitCode
from trustgate.models import Tier


def default_document() -> dict[str, Any]:
    return tomllib.loads(DEFAULT_CONFIG.read_text(encoding="utf-8"))


def to_toml(document: dict[str, Any]) -> bytes:
    """Serialise the small, flat configuration structure used in these tests."""

    def value(v: Any) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, str):
            return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
        raise TypeError(type(v))

    lines = [f"{k} = {value(v)}" for k, v in document.items() if not isinstance(v, dict)]
    for rule_id, rule in document.get("rules", {}).items():
        lines.append(f"[rules.{rule_id}]")
        lines.extend(f"{k} = {value(v)}" for k, v in rule.items())
    return "\n".join(lines).encode("utf-8")


# --- The shipped default configuration -------------------------------------


def test_default_config_loads() -> None:
    config = load_config(DEFAULT_CONFIG)
    assert sorted(config.rules) == [f"R{i}" for i in range(1, 10)]
    assert all(rule.enabled for rule in config.rules.values())


def test_default_config_tiers_match_specification() -> None:
    config = load_config(DEFAULT_CONFIG)
    high = {rule_id for rule_id, rule in config.rules.items() if rule.tier is Tier.HIGH}
    assert high == {"R1", "R2"}


def test_default_thresholds() -> None:
    config = load_config(DEFAULT_CONFIG)
    assert config.rule("R3").threshold_days == 30
    assert config.rule("R4").threshold_days == 730
    assert config.rule("R1").threshold_days is None


def test_every_rule_has_a_plain_english_description() -> None:
    config = load_config(DEFAULT_CONFIG)
    assert all(rule.description for rule in config.rules.values())


def test_config_hash_is_sha256_of_exact_file_bytes() -> None:
    config = load_config(DEFAULT_CONFIG)
    assert config.sha256 == hashlib.sha256(DEFAULT_CONFIG.read_bytes()).hexdigest()
    assert load_config(DEFAULT_CONFIG).sha256 == config.sha256


def test_config_hash_changes_when_content_changes() -> None:
    data = DEFAULT_CONFIG.read_bytes()
    assert parse_config(data).sha256 != parse_config(data + b"\n# comment\n").sha256


def test_unknown_rule_lookup_fails() -> None:
    with pytest.raises(KeyError):
        load_config(DEFAULT_CONFIG).rule("R10")


# --- Configurable values -----------------------------------------------------


def test_thresholds_are_configurable() -> None:
    doc = default_document()
    doc["rules"]["R3"]["min_package_age_days"] = 90
    doc["rules"]["R4"]["max_release_age_days"] = 365
    config = parse_config(to_toml(doc))
    assert config.rule("R3").threshold_days == 90
    assert config.rule("R4").threshold_days == 365


def test_rules_other_than_r6_can_be_disabled() -> None:
    doc = default_document()
    doc["rules"]["R7"]["enabled"] = False
    assert parse_config(to_toml(doc)).rule("R7").enabled is False


def test_round_trip_helper_preserves_default() -> None:
    assert parse_config(to_toml(default_document())).rules == load_config(DEFAULT_CONFIG).rules


# --- Invalid configurations --------------------------------------------------


def _mutate(path: list[str], new: Any) -> dict[str, Any]:
    doc = default_document()
    target = doc
    for key in path[:-1]:
        target = target[key]
    if new is _DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = new
    return doc


_DELETE = object()


@pytest.mark.parametrize(
    ("path", "new", "message"),
    [
        (["rules", "R9"], _DELETE, "missing: R9"),
        (["rules", "R10"], {"enabled": True, "tier": "LOW", "description": "x"}, "unknown keys"),
        (["rules", "R1", "severity"], "high", "unknown keys: severity"),
        (["rules", "R1", "description"], _DELETE, "missing: description"),
        (["rules", "R3", "min_package_age_days"], _DELETE, "missing: min_package_age_days"),
        (["rules", "R5", "threshold"], 3, "unknown keys: threshold"),
        (["rules", "R2", "tier"], "MEDIUM", "'tier' must be 'HIGH'"),
        (["rules", "R5", "tier"], "LOW", "'tier' must be 'MEDIUM'"),
        (["rules", "R5", "tier"], "medium", "'tier' must be 'MEDIUM'"),
        (["rules", "R1", "enabled"], "yes", "'enabled' must be true or false"),
        (["rules", "R6", "enabled"], False, "cannot be disabled"),
        (["rules", "R1", "description"], "   ", "non-empty string"),
        (["rules", "R3", "min_package_age_days"], 0, "between 1 and"),
        (["rules", "R3", "min_package_age_days"], -5, "between 1 and"),
        (["rules", "R4", "max_release_age_days"], 10**6, "between 1 and"),
        (["rules", "R4", "max_release_age_days"], True, "whole number"),
        (["rules", "R4", "max_release_age_days"], "730", "whole number"),
        (["schema_version"], 2, "schema_version must be 1"),
        (["schema_version"], _DELETE, "missing: schema_version"),
        (["extra"], "x", "unknown keys: extra"),
    ],
)
def test_invalid_configurations_are_rejected(path: list[str], new: Any, message: str) -> None:
    with pytest.raises(ConfigError, match=message.replace("(", r"\(")):
        parse_config(to_toml(_mutate(path, new)))


def test_rules_must_be_a_table() -> None:
    with pytest.raises(ConfigError, match="'rules' must be a table"):
        parse_config(b'schema_version = 1\nrules = "none"\n')


def test_invalid_toml_is_rejected() -> None:
    with pytest.raises(ConfigError, match="invalid TOML"):
        parse_config(b"schema_version = = 1")


def test_non_utf8_is_rejected() -> None:
    with pytest.raises(ConfigError, match="UTF-8"):
        parse_config(b"\xff\xfe")


def test_oversized_config_is_rejected() -> None:
    with pytest.raises(ConfigError, match="larger than"):
        parse_config(b"#" * (64 * 1024 + 1))


def test_missing_file_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found") as info:
        load_config(tmp_path / "absent.toml")
    assert info.value.exit_code is ExitCode.INVALID_INPUT


def test_directory_is_not_accepted_as_config(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_rule_specs_cover_r1_to_r9_exactly() -> None:
    assert list(RULE_SPECS) == [f"R{i}" for i in range(1, 10)]
