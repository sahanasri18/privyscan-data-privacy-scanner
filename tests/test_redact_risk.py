from privyscan.detectors import scan_text
from privyscan.redact import redact_text
from privyscan.risk import build_report


def test_redaction_preserves_surrounding_text():
    text = "Email alex@example.com for help"
    result = redact_text(text, scan_text(text))
    assert result == "Email [REDACTED] for help"


def test_report_counts_findings_and_risk():
    report = build_report(scan_text("password=hunter2 and alex@example.com"))
    assert report["total_findings"] == 2
    assert report["risk_score"] > 0
    assert report["risk_level"] in {"medium", "high", "critical"}


def test_redaction_rejects_empty_marker():
    try:
        redact_text("hello", [], "")
    except ValueError:
        pass
    else:
        raise AssertionError("Expected ValueError")
