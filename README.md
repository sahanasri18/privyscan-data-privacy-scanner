# PrivyScan — Data Privacy Scanner

PrivyScan is a local-first tool that detects sensitive information in text and files, assigns transparent risk levels, and produces redacted output. It combines explainable Python detection rules, batch file scanning, a FastAPI service and a React dashboard.

## Project status

- [x] Phase 1: detection engine, risk scoring, CLI, tests and sample data
- [x] Phase 2: batch file scanning, custom rules, redacted copies and privacy-safe reports
- [x] Phase 3: FastAPI API, React dashboard, analytics, redacted preview and CI build checks

[![Tests](https://github.com/sahanasri18/privyscan-data-privacy-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/sahanasri18/privyscan-data-privacy-scanner/actions/workflows/tests.yml)

## Features

- Detect email, phone candidates, Aadhaar-like formats, Luhn-valid payment-card-like numbers, IPv4 addresses, selected API tokens and password assignments.
- Add custom regex rules using JSON.
- Scan individual files or directories from the CLI.
- Generate redacted copies and privacy-safe batch reports.
- Calculate explainable risk scores and category/severity summaries.
- Use a local FastAPI endpoint and responsive React dashboard.
- Keep scan requests in memory; API responses omit matched raw values.

## Quick start — Python CLI

Requires Python 3.11+.

    python -m pip install -e ".[dev]"
    pytest
    privyscan scan --text "Contact alex@example.com or call +1 415 555 0134"
    privyscan scan --file examples/sample_input.txt --redact --output report.json

## Run the dashboard locally

Terminal 1 — API:

    python -m pip install -e ".[api]"
    uvicorn privyscan.api:app --reload --host 127.0.0.1 --port 8000

Terminal 2 — dashboard:

    cd frontend
    npm install
    npm run dev

Open the local Vite URL printed by the frontend command. API documentation is at http://127.0.0.1:8000/docs.

See [Phase 3 setup and API guide](docs/phase3-guide.md).

## Dashboard preview

![PrivyScan dashboard preview](docs/dashboard-preview.svg)

This is a static design preview. Run the app to use the interactive scanner.

## Detection coverage and limitations

Detection uses explainable pattern rules. It is not a legal compliance certification, DLP replacement, or guarantee that every secret or personal identifier will be found. Aadhaar-like detection is format-based only and does not validate identity or authenticity. Regex rules may produce false positives and false negatives.

## Privacy and safe use

- Use synthetic data for demonstrations and tests.
- Do not paste real customer records into a public demo.
- The API does not persist submitted scan text and does not return matched raw values.
- The included API configuration is for local use; do not expose it directly to the public internet.
- Custom regular expressions should only be loaded from trusted sources.

## License

MIT
