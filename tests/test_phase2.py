import json

import pytest

from privyscan.custom_rules import apply_custom_rules, load_custom_rules
from privyscan.file_scanner import discover_files, scan_files


def test_custom_rules_detect_configured_identifier(tmp_path):
    config = tmp_path / "rules.json"
    config.write_text(json.dumps([{
        "id": "EMPLOYEE_ID",
        "category": "Employee identifier",
        "pattern": r"\bEMP-[0-9]{5}\\b",
        "severity": "high",
    }]), encoding="utf-8")
    rules = load_custom_rules(config)
    matches = apply_custom_rules("Owner EMP-12345", rules)
    assert len(matches) == 1
    assert matches[0].value == "EMP-12345"
    assert matches[0].severity == "high"


def test_invalid_custom_rule_is_rejected(tmp_path):
    config = tmp_path / "rules.json"
    config.write_text('[{"id":"bad id","category":"x","pattern":"x"}]', encoding="utf-8")
    with pytest.raises(ValueError):
        load_custom_rules(config)


def test_duplicate_custom_rule_ids_are_rejected(tmp_path):
    config = tmp_path / "rules.json"
    item = {"id": "SAME_ID", "category": "x", "pattern": "x"}
    config.write_text(json.dumps([item, item]), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_custom_rules(config)


def test_directory_scan_redacts_and_does_not_expose_raw_values(tmp_path):
    source = tmp_path / "input"
    source.mkdir()
    file_path = source / "contacts.txt"
    file_path.write_text("Contact alex@example.com", encoding="utf-8")
    output = tmp_path / "redacted"
    report = scan_files(discover_files(source), redacted_dir=output)
    assert report["summary"]["files_scanned"] == 1
    assert "alex@example.com" not in json.dumps(report)
    redacted_files = list(output.glob("contacts_*.txt"))
    assert len(redacted_files) == 1
    assert redacted_files[0].read_text(encoding="utf-8") == "Contact [REDACTED]"


def test_directory_scan_skips_oversized_and_binary_files(tmp_path):
    source = tmp_path / "input"
    source.mkdir()
    (source / "large.txt").write_text("x" * 30, encoding="utf-8")
    (source / "binary.txt").write_bytes(b"hello\x00world")
    report = scan_files(discover_files(source), max_file_bytes=20)
    assert report["summary"]["files_skipped"] == 2
    assert report["summary"]["files_scanned"] == 0


def test_recursive_discovery_is_opt_in(tmp_path):
    source = tmp_path / "input"
    nested = source / "nested"
    nested.mkdir(parents=True)
    (nested / "nested.txt").write_text("test", encoding="utf-8")
    assert discover_files(source, recursive=False) == []
    assert len(discover_files(source, recursive=True)) == 1
