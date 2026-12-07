"""Transparent risk scoring for scan findings."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from .detectors import Finding

WEIGHTS = {"low": 5, "medium": 15, "high": 25, "critical": 35}


def build_report(findings: Iterable[Finding]) -> dict:
    items = list(findings)
    counts = Counter(item.severity for item in items)
    score = min(100, sum(WEIGHTS[item.severity] for item in items))
    level = "critical" if score >= 70 else "high" if score >= 40 else "medium" if score >= 15 else "low"
    return {
        "total_findings": len(items),
        "risk_score": score,
        "risk_level": level,
        "severity_counts": {key: counts.get(key, 0) for key in ("critical", "high", "medium", "low")},
        "categories": dict(sorted(Counter(item.category for item in items).items())),
        "findings": [
            {
                "category": item.category,
                "value": item.value,
                "start": item.start,
                "end": item.end,
                "severity": item.severity,
                "confidence": item.confidence,
                "rule_id": item.rule_id,
            }
            for item in items
        ],
    }
