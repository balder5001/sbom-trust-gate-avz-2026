"""Load and validate the risk rule configuration.

The configuration is a TOML file (see ``config/default.toml``). Validation is
strict: unknown keys, missing rules, wrong types and out-of-range thresholds
are rejected with a ``ConfigError`` rather than silently ignored.

This module only describes the rules. Evaluating them is the job of the
scoring engine.
"""

from __future__ import annotations

import hashlib
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from trustgate.exceptions import ConfigError
from trustgate.models import Tier

CONFIG_SCHEMA_VERSION = 1

# Largest accepted threshold: about 100 years. Anything above is almost
# certainly a mistake.
MAX_THRESHOLD_DAYS = 36_500

# Largest accepted configuration file, in bytes.
MAX_CONFIG_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class _RuleSpec:
    """The frozen part of a rule: its tier and its threshold key, if any."""

    tier: Tier
    threshold_key: str | None = None


# Frozen rule definitions for v0.1.0.
RULE_SPECS: Mapping[str, _RuleSpec] = MappingProxyType(
    {
        "R1": _RuleSpec(Tier.HIGH),
        "R2": _RuleSpec(Tier.HIGH),
        "R3": _RuleSpec(Tier.MEDIUM, "min_package_age_days"),
        "R4": _RuleSpec(Tier.MEDIUM, "max_release_age_days"),
        "R5": _RuleSpec(Tier.MEDIUM),
        "R6": _RuleSpec(Tier.MEDIUM),
        "R7": _RuleSpec(Tier.MEDIUM),
        "R8": _RuleSpec(Tier.MEDIUM),
        "R9": _RuleSpec(Tier.MEDIUM),
    }
)

# Rules that must stay enabled.
MANDATORY_RULES = frozenset({"R6"})

_BASE_RULE_KEYS = frozenset({"enabled", "tier", "description"})


@dataclass(frozen=True, slots=True, kw_only=True)
class RuleConfig:
    """The configured state of one rule."""

    rule_id: str
    enabled: bool
    tier: Tier
    description: str
    threshold_days: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Config:
    """A validated configuration and the SHA-256 of the exact file bytes."""

    rules: Mapping[str, RuleConfig]
    sha256: str
    source: str

    def rule(self, rule_id: str) -> RuleConfig:
        """Return the configuration for ``rule_id`` (for example ``"R3"``)."""
        try:
            return self.rules[rule_id]
        except KeyError:
            raise KeyError(f"unknown rule id: {rule_id}") from None


def load_config(path: str | Path) -> Config:
    """Read and validate a configuration file.

    Raises ``ConfigError`` if the file cannot be read or is invalid.
    """
    path = Path(path)
    try:
        if not path.is_file():
            raise ConfigError(f"configuration file not found: {path}")
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(f"{path}: file is larger than {MAX_CONFIG_BYTES} bytes")
        data = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path}: {exc.strerror}") from exc
    return parse_config(data, source=str(path))


def parse_config(data: bytes, *, source: str = "<config>") -> Config:
    """Validate configuration bytes. ``source`` is used in error messages."""
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{source}: configuration is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{source}: configuration is not valid UTF-8") from exc
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{source}: invalid TOML: {exc}") from exc

    _check_keys(document, required={"schema_version", "rules"}, where=source)

    version = document["schema_version"]
    if type(version) is not int or version != CONFIG_SCHEMA_VERSION:
        raise ConfigError(
            f"{source}: schema_version must be {CONFIG_SCHEMA_VERSION}, got {version!r}"
        )

    raw_rules = document["rules"]
    if not isinstance(raw_rules, dict):
        raise ConfigError(f"{source}: 'rules' must be a table")
    _check_keys(raw_rules, required=set(RULE_SPECS), where=f"{source}: [rules]")

    rules = {rule_id: _parse_rule(rule_id, raw_rules[rule_id], source) for rule_id in RULE_SPECS}
    return Config(
        rules=MappingProxyType(rules),
        sha256=hashlib.sha256(data).hexdigest(),
        source=source,
    )


def _parse_rule(rule_id: str, raw: Any, source: str) -> RuleConfig:
    where = f"{source}: [rules.{rule_id}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table")

    spec = RULE_SPECS[rule_id]
    required = set(_BASE_RULE_KEYS)
    if spec.threshold_key is not None:
        required.add(spec.threshold_key)
    _check_keys(raw, required=required, where=where)

    enabled = raw["enabled"]
    if not isinstance(enabled, bool):
        raise ConfigError(f"{where} 'enabled' must be true or false")
    if rule_id in MANDATORY_RULES and not enabled:
        raise ConfigError(f"{where} cannot be disabled: unknown information must never produce LOW")

    tier_value = raw["tier"]
    if tier_value != spec.tier.value:
        raise ConfigError(
            f"{where} 'tier' must be {spec.tier.value!r} in v0.1.0, got {tier_value!r}"
        )

    description = raw["description"]
    if not isinstance(description, str) or not description.strip():
        raise ConfigError(f"{where} 'description' must be a non-empty string")

    threshold: int | None = None
    if spec.threshold_key is not None:
        threshold = raw[spec.threshold_key]
        # bool is a subclass of int, so check the exact type.
        if type(threshold) is not int or not 1 <= threshold <= MAX_THRESHOLD_DAYS:
            raise ConfigError(
                f"{where} '{spec.threshold_key}' must be a whole number of days "
                f"between 1 and {MAX_THRESHOLD_DAYS}, got {threshold!r}"
            )

    return RuleConfig(
        rule_id=rule_id,
        enabled=enabled,
        tier=spec.tier,
        description=description.strip(),
        threshold_days=threshold,
    )


def _check_keys(table: Mapping[str, Any], *, required: set[str], where: str) -> None:
    """Reject missing and unexpected keys, listing them in sorted order."""
    missing = sorted(required - table.keys())
    unknown = sorted(table.keys() - required)
    if missing:
        raise ConfigError(f"{where} is missing: {', '.join(missing)}")
    if unknown:
        raise ConfigError(f"{where} has unknown keys: {', '.join(unknown)}")
