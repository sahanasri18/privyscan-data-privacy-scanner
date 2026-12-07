"""Explainable pattern-based detectors for common sensitive data."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Finding:
    category: str
    value: str
    start: int
    end: int
    severity: str
    confidence: float
    rule_id: str


# Patterns are intentionally conservative and documented. They identify formats,
# not whether a value is real, active, or belongs to a particular person.
RULES: tuple[tuple[str, str, str, float, re.Pattern[str]], ...] = (
    ("EMAIL", "Email address", "medium", 0.99,
     re.compile(r"(?<![\w.+-])[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("PHONE", "Phone number", "medium", 0.78,
     re.compile(r"(?<!\w)(?:\+?\d{1,3}[ .-]?)?(?:\(?\d{3,5}\)?[ .-]?)\d{3,5}[ .-]?\d{3,5}(?!\w)")),
    ("AADHAAR_LIKE", "Aadhaar-like 12-digit number", "high", 0.88,
     re.compile(r"(?<!\d)(?:\d[ -]?){11}\d(?!\d)")),
    ("CREDIT_CARD", "Payment-card-like number", "high", 0.90,
     re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")),
    ("IP_ADDRESS", "IPv4 address", "low", 0.99,
     re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")),
    ("API_KEY", "Possible API key or token", "critical", 0.82,
     re.compile(r"(?i)\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b")),
    ("PASSWORD", "Password assignment", "critical", 0.92,
     re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s,'\";]{4,})")),
)


def scan_text(text: str) -> list[Finding]:
    """Return detected sensitive-data candidates in source order."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    findings: list[Finding] = []
    for rule_id, category, severity, confidence, pattern in RULES:
        for match in pattern.finditer(text):
            # Password rule captures only the value, not the assignment label.
            start, end = match.span(1) if rule_id == "PASSWORD" and match.lastindex else match.span()
            value = text[start:end]
            if rule_id == "IP_ADDRESS":
                octets = value.split(".")
                if any(int(part) > 255 for part in octets):
                    continue
            if rule_id == "CREDIT_CARD":
                digits = re.sub(r"\D", "", value)
                if not 13 <= len(digits) <= 19 or not _luhn_valid(digits):
                    continue
            findings.append(Finding(
                category=category,
                value=value,
                start=start,
                end=end,
                severity=severity,
                confidence=confidence,
                rule_id=rule_id,
            ))

    # Overlapping candidates can occur (for example, a long digit string).
    # Keep the higher-severity / higher-confidence finding for each overlap.
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    findings.sort(key=lambda item: (item.start, -severity_rank[item.severity], -item.confidence))
    selected: list[Finding] = []
    for finding in findings:
        if selected and finding.start < selected[-1].end:
            continue
        selected.append(finding)
    return selected


def _luhn_valid(number: str) -> bool:
    total = 0
    parity = len(number) % 2
    for index, char in enumerate(number):
        digit = int(char)
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0
