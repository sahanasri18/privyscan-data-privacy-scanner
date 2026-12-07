"""Load and apply user-defined, explainable detection rules."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .detectors import Finding

ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


def load_custom_rules(path: Path | None) -> list[dict]:
    """Load rules from JSON; reject malformed or duplicate rule definitions."""
    if path is None:
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot load custom rules: {error}") from error
    if not isinstance(payload, list):
        raise ValueError("custom rules file must contain a JSON array")

    rules: list[dict] = []
    seen: set[str] = set()
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise ValueError(f"rule {index + 1} must be an object")
        rule_id = item.get("id")
        category = item.get("category")
        pattern = item.get("pattern")
        severity = item.get("severity", "medium")
        if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{1,39}", rule_id):
            raise ValueError(f"rule {index + 1}: id must use 2-40 uppercase letters, digits or underscores")
        if rule_id in seen:
            raise ValueError(f"duplicate custom rule id: {rule_id}")
        if not isinstance(category, str) or not category.strip() or len(category) > 80:
            raise ValueError(f"rule {rule_id}: category must be 1-80 characters")
        if not isinstance(pattern, str) or not pattern or len(pattern) > 300:
            raise ValueError(f"rule {rule_id}: pattern must be 1-300 characters")
        if severity not in ALLOWED_SEVERITIES:
            raise ValueError(f"rule {rule_id}: unsupported severity")
        try:
            compiled = re.compile(pattern)
        except re.error as error:
            raise ValueError(f"rule {rule_id}: invalid regular expression: {error}") from error
        rules.append({
            "id": rule_id,
            "category": category.strip(),
            "severity": severity,
            "confidence": 0.75,
            "compiled": compiled,
        })
        seen.add(rule_id)
    return rules


def apply_custom_rules(text: str, rules: list[dict]) -> list[Finding]:
    """Find custom pattern matches and return standard Finding objects."""
    findings: list[Finding] = []
    for rule in rules:
        for match in rule["compiled"].finditer(text):
            start, end = match.span()
            if start == end:
                continue
            findings.append(Finding(
                category=rule["category"],
                value=text[start:end],
                start=start,
                end=end,
                severity=rule["severity"],
                confidence=rule["confidence"],
                rule_id=rule["id"],
            ))
    return findings
