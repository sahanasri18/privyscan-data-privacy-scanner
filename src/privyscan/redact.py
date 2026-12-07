"""Redaction helpers that preserve the surrounding text."""

from __future__ import annotations

from .detectors import Finding


def redact_text(text: str, findings: list[Finding], replacement: str = "[REDACTED]") -> str:
    """Replace detected spans from right to left so offsets remain valid."""
    if not isinstance(replacement, str) or not replacement:
        raise ValueError("replacement must be a non-empty string")
    result = text
    for finding in sorted(findings, key=lambda item: item.start, reverse=True):
        result = result[:finding.start] + replacement + result[finding.end:]
    return result
