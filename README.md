# PrivyScan — Data Privacy Scanner

PrivyScan is a lightweight, local-first tool that detects sensitive information in text and files, assigns transparent risk levels, and produces redacted output. Phase 1 delivers the detection engine and automated tests. Later phases add file workflows, API and dashboard.

## Project status

- [x] Phase 1: detection engine, risk scoring, CLI, tests and sample data
- [x] Phase 2: batch file scanning, custom rules, redacted copies and privacy-safe reports
- [ ] Phase 3: API, dashboard and deployment

## Phase 1 quick start

[![Tests](https://github.com/sahanasri18/privyscan-data-privacy-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/sahanasri18/privyscan-data-privacy-scanner/actions/workflows/tests.yml)

Requires Python 3.11+.

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest
privyscan scan --text "Contact alex@example.com or call +1 415 555 0134"
privyscan scan --file examples/sample_input.txt --redact --output report.json
```

No external API, cloud upload, model download or paid service is required. Phase 1 scans input locally.

## Phase 2 — File scanning and custom rules

Scan a file or folder, optionally include subfolders, load custom regex rules, and write redacted copies without modifying the originals. Batch JSON reports exclude matched raw values. Files above the size limit, binary-looking files and unsupported extensions are skipped. See the [Phase 2 guide](docs/phase2-guide.md).

Examples:

```bash
privyscan scan --file examples/sample_input.txt
privyscan scan --directory ./data --recursive --output reports/scan.json
privyscan scan --directory ./data --rules examples/custom-rules.json --redacted-dir ./redacted --output reports/scan.json
```

## Detection coverage

Phase 1 recognises email addresses, phone-number candidates, Aadhaar-like 12-digit formats, payment-card-like numbers (with Luhn validation), IPv4 addresses, selected API-token formats and password assignments. Each finding includes its category, source position, severity and rule-level confidence. See [detection rules](docs/detection-rules.md) and [architecture](docs/architecture.md).

## Scope and limitations

Detection uses explainable pattern rules. It is not a legal compliance certification, DLP replacement, or guarantee that every secret or personal identifier will be found. Never use real customer data in sample tests. Aadhaar-like detection is format-based only and does not validate identity or number authenticity.

## License

MIT