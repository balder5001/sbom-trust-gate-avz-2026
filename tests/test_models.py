"""Tests for the shared data models."""

from __future__ import annotations

import dataclasses
import socket
from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from trustgate.exceptions import (
    CacheError,
    ConfigError,
    ExitCode,
    FixtureError,
    InputError,
    SourceError,
    TrustGateError,
)
from trustgate.models import (
    REQUIRED_SIGNALS,
    Assessment,
    CacheStatus,
    DataMode,
    DistributionFile,
    OsvAdvisory,
    ParsedRequirement,
    PinStatus,
    Resolution,
    ResolutionMethod,
    RunMetadata,
    Signal,
    SignalId,
    SignalStatus,
    SourceEvidence,
    Tier,
    TriggeredRule,
)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
SHA = "a" * 64


def make_requirement(**overrides: object) -> ParsedRequirement:
    values: dict[str, object] = {
        "line_number": 1,
        "original_text": "requests==2.32.3",
        "original_name": "requests",
        "normalised_name": "requests",
        "specifier": "==2.32.3",
        "requested_version": "2.32.3",
        "pin_status": PinStatus.PINNED,
    }
    values.update(overrides)
    return ParsedRequirement(**values)  # type: ignore[arg-type]


def make_signal(status: SignalStatus) -> Signal:
    return Signal(signal_id=SignalId.OSV_RESULT, status=status, explanation="test")


# --- Tiers and enums -------------------------------------------------------


def test_tier_precedence_is_high_over_medium_over_low() -> None:
    assert Tier.HIGH.rank > Tier.MEDIUM.rank > Tier.LOW.rank
    assert max([Tier.MEDIUM, Tier.HIGH, Tier.LOW], key=lambda t: t.rank) is Tier.HIGH


@pytest.mark.parametrize(
    ("member", "text"),
    [
        (Tier.HIGH, "HIGH"),
        (SignalStatus.UNKNOWN, "unknown"),
        (PinStatus.UNPINNED, "unpinned"),
        (DataMode.FIXTURE, "fixture"),
        (ResolutionMethod.HIGHEST_SATISFYING, "highest_satisfying"),
    ],
)
def test_enums_serialise_as_plain_strings(member: object, text: str) -> None:
    assert member == text
    assert str(member) == text


def test_signal_status_has_three_distinct_states() -> None:
    assert {s.value for s in SignalStatus} == {"confirmed", "absent", "unknown"}


def test_required_signals_match_specification() -> None:
    assert REQUIRED_SIGNALS == {
        SignalId.PACKAGE_EXISTS,
        SignalId.FIRST_RELEASE_DATE,
        SignalId.LATEST_RELEASE_DATE,
        SignalId.RESOLVED_VERSION,
        SignalId.OSV_RESULT,
    }


# --- UTC enforcement -------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        datetime(2026, 12, 1, 12, 0),  # noqa: DTZ001 - naive datetime on purpose
        datetime(2026, 12, 1, 12, 0, tzinfo=timezone(timedelta(hours=1))),
    ],
)
def test_naive_or_non_utc_timestamps_are_rejected(bad: datetime) -> None:
    with pytest.raises(ValueError, match="UTC"):
        DistributionFile(filename="x-1.0.tar.gz", upload_time=bad, yanked=False)


def test_missing_upload_time_is_allowed_and_not_invented() -> None:
    file = DistributionFile(filename="x-1.0.tar.gz", upload_time=None, yanked=False)
    assert file.upload_time is None


# --- Run metadata ------------------------------------------------------------


def test_run_metadata_defaults_state_direct_scope_and_schema_version() -> None:
    meta = RunMetadata(
        tool_name="trustgate",
        tool_version="0.1.0",
        run_timestamp=NOW,
        reference_date=date(2026, 12, 1),
        data_mode=DataMode.FIXTURE,
        input_sha256=SHA,
        config_sha256=SHA,
    )
    assert meta.dependency_scope == "direct"
    assert meta.schema_version
    assert meta.warnings == ()


@pytest.mark.parametrize("bad_hash", ["", "A" * 64, "a" * 63, "g" * 64])
def test_run_metadata_rejects_invalid_hashes(bad_hash: str) -> None:
    with pytest.raises(ValueError, match="hexadecimal"):
        RunMetadata(
            tool_name="trustgate",
            tool_version="0.1.0",
            run_timestamp=NOW,
            reference_date=date(2026, 12, 1),
            data_mode=DataMode.LIVE,
            input_sha256=bad_hash,
            config_sha256=SHA,
        )


def test_run_metadata_reference_date_must_be_a_date_not_datetime() -> None:
    with pytest.raises(TypeError):
        RunMetadata(
            tool_name="trustgate",
            tool_version="0.1.0",
            run_timestamp=NOW,
            reference_date=NOW,
            data_mode=DataMode.LIVE,
            input_sha256=SHA,
            config_sha256=SHA,
        )


# --- Requirements and resolution --------------------------------------------


def test_models_are_immutable() -> None:
    req = make_requirement()
    with pytest.raises(dataclasses.FrozenInstanceError):
        req.normalised_name = "other"  # type: ignore[misc]


def test_pinned_requirement_needs_requested_version() -> None:
    with pytest.raises(ValueError, match="pinned"):
        make_requirement(requested_version=None)


def test_line_numbers_start_at_one() -> None:
    with pytest.raises(ValueError):
        make_requirement(line_number=0)


@pytest.mark.parametrize(
    ("method", "version", "valid"),
    [
        (ResolutionMethod.EXACT_PIN, "1.0", True),
        (ResolutionMethod.HIGHEST_SATISFYING, "1.0", True),
        (ResolutionMethod.UNRESOLVED, None, True),
        (ResolutionMethod.UNRESOLVED, "1.0", False),
        (ResolutionMethod.EXACT_PIN, None, False),
    ],
)
def test_resolution_version_is_consistent_with_method(
    method: ResolutionMethod, version: str | None, valid: bool
) -> None:
    def build() -> Resolution:
        return Resolution(
            original_specifier=">=1.0",
            requested_version=None,
            resolved_version=version,
            method=method,
            resolved_at=NOW,
            reference_date=date(2026, 12, 1),
        )

    if valid:
        assert build().resolved_version == version
    else:
        with pytest.raises(ValueError):
            build()


def test_resolution_yank_status_defaults_to_unknown() -> None:
    res = Resolution(
        original_specifier="",
        requested_version=None,
        resolved_version=None,
        method=ResolutionMethod.UNRESOLVED,
        resolved_at=NOW,
        reference_date=date(2026, 12, 1),
    )
    assert res.yank_status is SignalStatus.UNKNOWN


# --- Source evidence ---------------------------------------------------------


def test_fixture_and_live_cache_status_cannot_be_mixed() -> None:
    with pytest.raises(ValueError):
        SourceEvidence(
            source_name="pypi-simple",
            url="https://pypi.org/simple/requests/",
            data_mode=DataMode.FIXTURE,
            cache_status=CacheStatus.HIT,
            retrieved_at=NOW,
        )
    with pytest.raises(ValueError):
        SourceEvidence(
            source_name="pypi-simple",
            url="https://pypi.org/simple/requests/",
            data_mode=DataMode.LIVE,
            cache_status=CacheStatus.FIXTURE,
            retrieved_at=NOW,
        )


def test_source_with_error_is_not_successful() -> None:
    evidence = SourceEvidence(
        source_name="osv",
        url="https://api.osv.dev/v1/query",
        data_mode=DataMode.LIVE,
        cache_status=CacheStatus.DISABLED,
        retrieved_at=None,
        error="timeout",
    )
    assert not evidence.succeeded


# --- OSV advisories ----------------------------------------------------------


@pytest.mark.parametrize(("advisory_id", "malicious"), [("MAL-2025-1", True), ("GHSA-x", False)])
def test_mal_prefix_identifies_malicious_package_entries(advisory_id: str, malicious: bool) -> None:
    adv = OsvAdvisory(
        advisory_id=advisory_id,
        affects_resolved_version=SignalStatus.CONFIRMED,
        match_evidence="test",
    )
    assert adv.is_malicious_package_entry is malicious


def test_withdrawn_status_comes_from_timestamp() -> None:
    active = OsvAdvisory(
        advisory_id="PYSEC-1", affects_resolved_version=SignalStatus.ABSENT, match_evidence=""
    )
    withdrawn = OsvAdvisory(
        advisory_id="PYSEC-2",
        affects_resolved_version=SignalStatus.CONFIRMED,
        match_evidence="",
        withdrawn_at=NOW,
    )
    assert not active.withdrawn
    assert withdrawn.withdrawn


# --- Assessment invariants ---------------------------------------------------


def test_assessment_tier_must_match_highest_triggered_rule() -> None:
    rules = (
        TriggeredRule(rule_id="R5", tier=Tier.MEDIUM, explanation="unpinned"),
        TriggeredRule(rule_id="R2", tier=Tier.HIGH, explanation="advisory"),
    )
    ok = Assessment(
        requirement=make_requirement(),
        resolution=None,
        tier=Tier.HIGH,
        decision_reason="R2",
        triggered_rules=rules,
    )
    assert ok.tier is Tier.HIGH
    assert [r.rule_id for r in ok.triggered_rules] == ["R5", "R2"]
    with pytest.raises(ValueError):
        Assessment(
            requirement=make_requirement(),
            resolution=None,
            tier=Tier.MEDIUM,
            decision_reason="wrong",
            triggered_rules=rules,
        )


def test_assessment_above_low_needs_a_rule() -> None:
    with pytest.raises(ValueError):
        Assessment(
            requirement=make_requirement(),
            resolution=None,
            tier=Tier.MEDIUM,
            decision_reason="no rule",
        )


def test_unknown_signal_can_never_be_low() -> None:
    with pytest.raises(ValueError, match="unknown"):
        Assessment(
            requirement=make_requirement(),
            resolution=None,
            tier=Tier.LOW,
            decision_reason="none",
            signals=(make_signal(SignalStatus.UNKNOWN),),
        )


def test_low_with_evaluated_signals_is_allowed() -> None:
    assessment = Assessment(
        requirement=make_requirement(),
        resolution=None,
        tier=Tier.LOW,
        decision_reason="no rules fired",
        signals=(make_signal(SignalStatus.ABSENT),),
    )
    assert assessment.package == "requests"
    assert assessment.resolved_version is None


# --- Exceptions ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (InputError("bad"), ExitCode.INVALID_INPUT),
        (ConfigError("bad"), ExitCode.INVALID_INPUT),
        (SourceError("down", source="osv"), ExitCode.TOOL_ERROR),
        (FixtureError("missing"), ExitCode.TOOL_ERROR),
        (CacheError("corrupt"), ExitCode.TOOL_ERROR),
    ],
)
def test_errors_map_to_non_security_exit_codes(error: TrustGateError, code: ExitCode) -> None:
    assert error.exit_code == code
    assert error.exit_code not in (ExitCode.MEDIUM, ExitCode.HIGH)


def test_exit_code_values_match_specification() -> None:
    assert [c.value for c in ExitCode] == [0, 1, 2, 3, 4]


def test_input_error_includes_line_number() -> None:
    error = InputError("editable installs are not supported", line_number=7)
    assert error.line_number == 7
    assert str(error).startswith("line 7:")


# --- Test harness --------------------------------------------------------------


def test_network_is_blocked_during_tests() -> None:
    with pytest.raises(RuntimeError, match="network access is disabled"):
        socket.create_connection(("pypi.org", 443), timeout=1)
