"""Shared data models.

These dataclasses describe the information that flows between the parser,
resolver, metadata providers, scoring engine and reporting. They contain
data and small validation checks only. They do not perform I/O and do not
make risk decisions.

Design notes:

* Three-state information (confirmed, absent, unknown) uses ``SignalStatus``
  rather than ``bool | None``, so that "unknown" is never mistaken for "no".
* All timestamps must be timezone-aware UTC ``datetime`` values.
* Instances are frozen and use tuples, so evidence cannot be changed after
  it has been recorded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from enum import StrEnum

# Version of the evidence.json structure. Increase it whenever a field is
# added, removed or changes meaning.
EVIDENCE_SCHEMA_VERSION = "1.0"

DEPENDENCY_SCOPE = "direct"
DEPENDENCY_SCOPE_DESCRIPTION = (
    "Declared direct dependencies only. Transitive dependencies are not resolved or assessed."
)

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def require_utc(value: datetime | None, field_name: str) -> None:
    """Raise ``ValueError`` unless ``value`` is ``None`` or an aware UTC datetime."""
    if value is None:
        return
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError(f"{field_name} must be a timezone-aware UTC datetime")


class Tier(StrEnum):
    """Risk tier. Precedence is HIGH > MEDIUM > LOW."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

    @property
    def rank(self) -> int:
        """Numeric order used only to compare tiers (LOW=0, MEDIUM=1, HIGH=2)."""
        return _TIER_RANK[self]


_TIER_RANK = {Tier.LOW: 0, Tier.MEDIUM: 1, Tier.HIGH: 2}


class SignalStatus(StrEnum):
    """Outcome of evaluating one signal.

    CONFIRMED: the source positively confirmed the condition.
    ABSENT: the source positively confirmed the condition does not hold.
    UNKNOWN: the condition could not be evaluated (error, missing data).
    """

    CONFIRMED = "confirmed"
    ABSENT = "absent"
    UNKNOWN = "unknown"


class PinStatus(StrEnum):
    """Whether a requirement names one exact version."""

    PINNED = "pinned"
    UNPINNED = "unpinned"


class DataMode(StrEnum):
    """Where metadata came from for a run."""

    LIVE = "live"
    FIXTURE = "fixture"


class CacheStatus(StrEnum):
    """How a source response was obtained."""

    HIT = "hit"  # served from the runtime cache
    MISS = "miss"  # fetched live and stored in the cache
    REFRESHED = "refreshed"  # cache bypassed with --refresh, then stored
    DISABLED = "disabled"  # fetched live with --no-cache, not stored
    FIXTURE = "fixture"  # read from recorded fixtures, cache not used


class ResolutionMethod(StrEnum):
    """How the assessed version was chosen."""

    EXACT_PIN = "exact_pin"  # taken exactly as declared
    HIGHEST_SATISFYING = "highest_satisfying"  # highest eligible version within the specifier
    UNRESOLVED = "unresolved"  # no version could be determined


class SignalId(StrEnum):
    """Identifiers for the signals the scoring engine can evaluate."""

    PACKAGE_EXISTS = "package_exists"
    FIRST_RELEASE_DATE = "first_release_date"
    LATEST_RELEASE_DATE = "latest_release_date"
    RESOLVED_VERSION = "resolved_version"
    OSV_RESULT = "osv_result"
    REPOSITORY_LINK = "repository_link"
    PINNED_VERSION_EXISTS = "pinned_version_exists"
    PINNED_VERSION_YANKED = "pinned_version_yanked"


# Signals that must be successfully evaluated before LOW is possible.
# Release history is represented by the first and latest release dates.
REQUIRED_SIGNALS: frozenset[SignalId] = frozenset(
    {
        SignalId.PACKAGE_EXISTS,
        SignalId.FIRST_RELEASE_DATE,
        SignalId.LATEST_RELEASE_DATE,
        SignalId.RESOLVED_VERSION,
        SignalId.OSV_RESULT,
    }
)


# ---------------------------------------------------------------------------
# Run metadata
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, kw_only=True)
class RunMetadata:
    """Information that identifies one run and makes it reproducible."""

    tool_name: str
    tool_version: str
    run_timestamp: datetime
    reference_date: date
    data_mode: DataMode
    input_sha256: str
    config_sha256: str
    schema_version: str = EVIDENCE_SCHEMA_VERSION
    dependency_scope: str = DEPENDENCY_SCOPE
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require_utc(self.run_timestamp, "run_timestamp")
        if isinstance(self.reference_date, datetime) or not isinstance(self.reference_date, date):
            raise TypeError("reference_date must be a date, not a datetime")
        for name in ("input_sha256", "config_sha256"):
            if not _SHA256_HEX.fullmatch(getattr(self, name)):
                raise ValueError(f"{name} must be 64 lowercase hexadecimal characters")


# ---------------------------------------------------------------------------
# Parsed requirement
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RequirementHash:
    """One ``--hash=algorithm:value`` option. Recorded, not verified, in v0.1.0."""

    algorithm: str
    value: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ParsedRequirement:
    """One declared direct dependency as written in the requirements file.

    ``line_number`` is the first physical line of the requirement.
    ``duplicate_line_numbers`` lists the lines of identical duplicate entries
    that were merged into this one.
    """

    line_number: int
    original_text: str
    original_name: str
    normalised_name: str
    specifier: str
    requested_version: str | None
    pin_status: PinStatus
    extras: tuple[str, ...] = ()
    marker: str | None = None
    hashes: tuple[RequirementHash, ...] = ()
    duplicate_line_numbers: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.line_number < 1:
            raise ValueError("line_number must be 1 or greater")
        if self.pin_status is PinStatus.PINNED and self.requested_version is None:
            raise ValueError("a pinned requirement must record its requested version")


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributionFile:
    """One distribution file (wheel or sdist) listed by the PyPI Simple API.

    ``yanked`` is a plain boolean because PEP 691 always states the yank
    status of a listed file. ``upload_time`` is ``None`` when PyPI did not
    supply it; it is never guessed.
    """

    filename: str
    upload_time: datetime | None
    yanked: bool
    yank_reason: str | None = None

    def __post_init__(self) -> None:
        require_utc(self.upload_time, "upload_time")


@dataclass(frozen=True, slots=True, kw_only=True)
class Resolution:
    """The version chosen for assessment and how it was chosen."""

    original_specifier: str
    requested_version: str | None
    resolved_version: str | None
    method: ResolutionMethod
    resolved_at: datetime
    reference_date: date
    yank_status: SignalStatus = SignalStatus.UNKNOWN
    yank_reasons: tuple[str, ...] = ()
    files: tuple[DistributionFile, ...] = ()
    explanation: str = ""

    def __post_init__(self) -> None:
        require_utc(self.resolved_at, "resolved_at")
        if (self.method is ResolutionMethod.UNRESOLVED) != (self.resolved_version is None):
            raise ValueError("resolved_version must be None exactly when the method is UNRESOLVED")


# ---------------------------------------------------------------------------
# Source evidence and signals
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceEvidence:
    """Where a piece of data came from and how fresh it was.

    ``data_age`` is the age of the data relative to the run. ``cache_age``
    is how long the response had been in the runtime cache, and is ``None``
    when the cache was not used.
    """

    source_name: str
    url: str
    data_mode: DataMode
    cache_status: CacheStatus
    retrieved_at: datetime | None
    http_status: int | None = None
    data_age: timedelta | None = None
    cache_age: timedelta | None = None
    error: str | None = None
    raw_evidence_ref: str | None = None

    def __post_init__(self) -> None:
        require_utc(self.retrieved_at, "retrieved_at")
        if self.data_mode is DataMode.FIXTURE and self.cache_status is not CacheStatus.FIXTURE:
            raise ValueError("fixture data must have cache_status FIXTURE")
        if self.data_mode is DataMode.LIVE and self.cache_status is CacheStatus.FIXTURE:
            raise ValueError("live data cannot have cache_status FIXTURE")

    @property
    def succeeded(self) -> bool:
        """True when the source returned a usable answer."""
        return self.error is None


SignalValue = str | int | bool | None


@dataclass(frozen=True, slots=True, kw_only=True)
class Signal:
    """The evaluated state of one signal for one package.

    ``value`` holds a simple, JSON-friendly detail such as a date in ISO
    format or a version string. ``source`` names the ``SourceEvidence``
    that produced it.
    """

    signal_id: SignalId
    status: SignalStatus
    explanation: str
    value: SignalValue = None
    source: str | None = None


# ---------------------------------------------------------------------------
# OSV evidence
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RangeEvent:
    """One OSV range event, for example ``introduced: 1.0`` or ``fixed: 1.2``."""

    kind: str
    version: str


@dataclass(frozen=True, slots=True, kw_only=True)
class AffectedRange:
    """One OSV ``affected[].ranges[]`` entry, preserved as supplied."""

    range_type: str
    events: tuple[RangeEvent, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class OsvAdvisory:
    """One OSV advisory returned for a package, with local verification.

    ``affects_resolved_version`` is the result of checking the advisory's
    ranges and versions locally with ``packaging``, independently of OSV
    returning the advisory as a match.
    """

    advisory_id: str
    affects_resolved_version: SignalStatus
    match_evidence: str
    withdrawn_at: datetime | None = None
    summary: str | None = None
    references: tuple[str, ...] = ()
    affected_package: str | None = None
    affected_ranges: tuple[AffectedRange, ...] = ()
    affected_versions: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()
    raw_advisory_ref: str | None = None

    def __post_init__(self) -> None:
        require_utc(self.withdrawn_at, "withdrawn_at")

    @property
    def withdrawn(self) -> bool:
        """True when OSV marks the advisory as withdrawn."""
        return self.withdrawn_at is not None

    @property
    def is_malicious_package_entry(self) -> bool:
        """True for OSV malicious-package entries (IDs beginning with ``MAL-``)."""
        return self.advisory_id.startswith("MAL-")


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, kw_only=True)
class TriggeredRule:
    """A rule that fired, with the tier it assigns and why it fired."""

    rule_id: str
    tier: Tier
    explanation: str


@dataclass(frozen=True, slots=True, kw_only=True)
class Assessment:
    """The final decision for one declared dependency and its evidence."""

    requirement: ParsedRequirement
    resolution: Resolution | None
    tier: Tier
    decision_reason: str
    signals: tuple[Signal, ...] = ()
    triggered_rules: tuple[TriggeredRule, ...] = ()
    advisories: tuple[OsvAdvisory, ...] = ()
    sources: tuple[SourceEvidence, ...] = ()

    def __post_init__(self) -> None:
        if self.triggered_rules:
            highest = max(rule.tier.rank for rule in self.triggered_rules)
            if self.tier.rank != highest:
                raise ValueError("tier must equal the highest tier among the triggered rules")
        elif self.tier is not Tier.LOW:
            raise ValueError("a tier above LOW requires at least one triggered rule")
        # Safety net: unknown information can never produce LOW.
        if self.tier is Tier.LOW and any(s.status is SignalStatus.UNKNOWN for s in self.signals):
            raise ValueError("an assessment with an unknown signal cannot be LOW")

    @property
    def package(self) -> str:
        """The normalised package name."""
        return self.requirement.normalised_name

    @property
    def resolved_version(self) -> str | None:
        """The assessed version, or ``None`` if it could not be determined."""
        return self.resolution.resolved_version if self.resolution else None
