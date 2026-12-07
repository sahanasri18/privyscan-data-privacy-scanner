"""Command-line interface for PrivyScan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detectors import scan_text
from .redact import redact_text
from .risk import build_report


def main() -> int:
    parser = argparse.ArgumentParser(prog="privyscan", description="Scan text for common sensitive-data patterns.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="Scan inline text or a UTF-8 text file")
    source = scan_parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--text", help="Text to scan")
    source.add_argument("--file", type=Path, help="Path to a UTF-8 text file")
    scan_parser.add_argument("--redact", action="store_true", help="Include redacted text in the JSON report")
    scan_parser.add_argument("--output", type=Path, help="Write JSON report to this path")

    args = parser.parse_args()
    try:
        text = args.text if args.text is not None else args.file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        print(f"privyscan: cannot read input: {error}", file=sys.stderr)
        return 2

    findings = scan_text(text)
    report = build_report(findings)
    if args.redact:
        report["redacted_text"] = redact_text(text, findings)

    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
