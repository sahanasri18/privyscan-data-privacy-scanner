"""Batch scanning for local text files."""

from __future__ import annotations

from pathlib import Path
import hashlib

from .custom_rules import apply_custom_rules
from .detectors import Finding, scan_text
from .redact import redact_text

DEFAULT_EXTENSIONS = {
    ".txt", ".csv", ".log", ".md", ".json", ".xml", ".yaml", ".yml",
    ".ini", ".conf", ".py", ".js", ".ts", ".tsx", ".jsx", ".html",
    ".css", ".sql", ".env", ".sh", ".toml", ".properties",
}


def discover_files(source: Path, recursive: bool = False, extensions: set[str] | None = None) -> list[Path]:
    """Return supported regular files in deterministic order."""
    allowed = {item.lower() if item.startswith(".") else f".{item.lower()}" for item in (extensions or DEFAULT_EXTENSIONS)}
    if source.is_file():
        candidates = [source]
    elif source.is_dir():
        candidates = source.rglob("*") if recursive else source.glob("*")
    else:
        raise FileNotFoundError(f"input path does not exist: {source}")

    return sorted(
        (path for path in candidates if not path.is_symlink() and path.is_file() and path.suffix.lower() in allowed),
        key=lambda path: str(path).lower(),
    )


def scan_files(
    files: list[Path],
    custom_rules: list[dict] | None = None,
    max_file_bytes: int = 1_000_000,
    redacted_dir: Path | None = None,
) -> dict:
    """Scan files and optionally write redacted copies; raw values stay out of report."""
    if max_file_bytes < 1:
        raise ValueError("max_file_bytes must be positive")
    custom_rules = custom_rules or []
    results: list[dict] = []
    totals = {"files_scanned": 0, "files_skipped": 0, "total_findings": 0}
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts: dict[str, int] = {}

    for path in files:
        try:
            if path.stat().st_size > max_file_bytes:
                totals["files_skipped"] += 1
                results.append({"file": str(path), "status": "skipped", "reason": "file exceeds size limit"})
                continue
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            totals["files_skipped"] += 1
            results.append({"file": str(path), "status": "skipped", "reason": "unreadable or not UTF-8 text"})
            continue
        if "\x00" in content:
            totals["files_skipped"] += 1
            results.append({"file": str(path), "status": "skipped", "reason": "binary content detected"})
            continue

        findings = scan_text(content)
        findings.extend(apply_custom_rules(content, custom_rules))
        findings = _remove_overlaps(findings)
        redacted_path = None
        if redacted_dir is not None:
            suffix = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[:8]
            destination = redacted_dir / f"{path.stem}_{suffix}{path.suffix}"
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(redact_text(content, findings), encoding="utf-8")
            redacted_path = str(destination)

        for item in findings:
            severity_counts[item.severity] += 1
            category_counts[item.category] = category_counts.get(item.category, 0) + 1
        totals["files_scanned"] += 1
        totals["total_findings"] += len(findings)
        results.append({
            "file": str(path),
            "status": "scanned",
            "finding_count": len(findings),
            "risk_score": min(100, sum({"low": 5, "medium": 15, "high": 25, "critical": 35}[x.severity] for x in findings)),
            "findings": [
                {
                    "category": item.category,
                    "start": item.start,
                    "end": item.end,
                    "severity": item.severity,
                    "confidence": item.confidence,
                    "rule_id": item.rule_id,
                }
                for item in findings
            ],
            "redacted_file": redacted_path,
        })

    score = min(100, sum(
        severity_counts[level] * weight
        for level, weight in {"low": 5, "medium": 15, "high": 25, "critical": 35}.items()
    ))
    risk_level = "critical" if score >= 70 else "high" if score >= 40 else "medium" if score >= 15 else "low"
    return {
        "summary": {
            **totals,
            "risk_score": score,
            "risk_level": risk_level,
            "severity_counts": severity_counts,
            "categories": dict(sorted(category_counts.items())),
        },
        "files": results,
        "privacy_note": "Raw matched values are intentionally excluded from this report.",
    }


def _remove_overlaps(findings: list[Finding]) -> list[Finding]:
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    findings.sort(key=lambda item: (item.start, -rank[item.severity], -item.confidence))
    selected: list[Finding] = []
    for item in findings:
        if selected and item.start < selected[-1].end:
            continue
        selected.append(item)
    return selected
