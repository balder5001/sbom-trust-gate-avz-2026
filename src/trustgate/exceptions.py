"""Exception hierarchy and exit codes.

Every error the tool raises on purpose derives from ``TrustGateError`` and
carries the exit code the CLI should return. Errors are never security
outcomes: exit codes 3 and 4 are produced only by a completed assessment.
"""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Process exit codes returned by the ``trustgate`` command."""

    OK = 0  # every dependency assessed as LOW
    TOOL_ERROR = 1  # tool error or unexpected failure
    INVALID_INPUT = 2  # invalid input, configuration or usage
    MEDIUM = 3  # at least one MEDIUM and no HIGH
    HIGH = 4  # at least one HIGH


class TrustGateError(Exception):
    """Base class for all expected errors raised by the tool."""

    exit_code: ExitCode = ExitCode.TOOL_ERROR


class InputError(TrustGateError):
    """The requirements file is invalid or uses an unsupported construct.

    ``line_number`` is the 1-based physical line where the problem starts,
    when it is known.
    """

    exit_code = ExitCode.INVALID_INPUT

    def __init__(self, message: str, *, line_number: int | None = None) -> None:
        self.line_number = line_number
        prefix = f"line {line_number}: " if line_number is not None else ""
        super().__init__(f"{prefix}{message}")


class ConfigError(TrustGateError):
    """The rule configuration file is missing, malformed or invalid."""

    exit_code = ExitCode.INVALID_INPUT


class SourceError(TrustGateError):
    """A metadata source (PyPI or OSV) could not provide a usable answer.

    Providers raise this for network failures, rate limiting, server errors
    and invalid responses. The assessment turns it into an unknown signal
    (rule R6). It must never be interpreted as a confirmed absence.
    """

    def __init__(self, message: str, *, source: str, status_code: int | None = None) -> None:
        self.source = source
        self.status_code = status_code
        super().__init__(f"{source}: {message}")


class FixtureError(TrustGateError):
    """Fixture data is missing, malformed or inconsistent.

    Fixture mode fails closed: this error stops the run and live data is
    never substituted.
    """


class CacheError(TrustGateError):
    """The runtime cache could not be read or written safely."""
