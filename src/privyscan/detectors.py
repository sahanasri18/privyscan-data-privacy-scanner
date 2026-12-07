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


# Patterns identify formats, not whether a value is real or belongs to a person.
RULES: tuple[tuple[str, str, str, float, re.Pattern[str]], ...] = (
    ("EMAIL", "Email address", "medium", 0.99,
     re.compile(r"(?<![\w.+-])[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("PHONE", "Phone number", "medium", 0.78,
     re.compile(r"(?<!\w)(?:\+?\d{1,3}[ .-]?)?(?:\(?\d{3,5}\)?[ .-]?)\d{3,5}[ .-]?\d{3,5}(?!\w)")),
    ("AADHAAR_LIKE", "Aadhaar-like 12-digit number", "high", 0.88,
     re.compile(r"(?<!\d)(?:\d[ -]?){11}\d(?![ -]?\d)")),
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
            start, end = match.span(1) if rule_id == "PASSWORD" and match.lastindex else match.span()
            value = text[start:end]
            if rule_id == "AADHAAR_LIKE":
                left, right = start, end
                while left > 0 and text[left - 1] in "0123456789 -":
                    left -= 1
                while right < len(text) and text[right] in "0123456789 -":
                    right += 1
                if len(re.sub(r"\\D", "", text[left:right])) != 12:
                    continue
            if rule_id == "PHONE":
                if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
                    continue
                left, right = start, end
                allowed = "0123456789 .-()+"
                while left > 0 and text[left - 1] in allowed:
                    left -= 1
                while right < len(text) and text[right] in allowed:
                    right += 1
                if len(re.sub(r"\D", "", text[left:right])) > 15:
                    continue
            if rule_id == "IP_ADDRESS":
                if any(int(part) > 255 for part in value.split(".")):
                    continue
            if rule_id == "CREDIT_CARD":
                digits = re.sub(r"\D", "", value)
                if not 13 <= len(digits) <= 19 or not _luhn_valid(digits):
                    continue
            findings.append(Finding(category, value, start, end, severity, confidence, rule_id))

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
