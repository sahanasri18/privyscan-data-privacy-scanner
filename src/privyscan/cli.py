"""Command-line interface for PrivyScan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .custom_rules import load_custom_rules
from .detectors import scan_text
from .file_scanner import discover_files, scan_files
from .redact import redact_text
from .risk import build_report


def main() -> int:
    parser = argparse.ArgumentParser(prog="privyscan", description="Scan text and files for common sensitive-data patterns.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="Scan text, a file or a directory")
    source = scan_parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--text", help="Inline text to scan")
    source.add_argument("--file", type=Path, help="Path to a UTF-8 text file")
    source.add_argument("--directory", type=Path, help="Directory containing supported text files")
    scan_parser.add_argument("--recursive", action="store_true", help="Include subdirectories")
    scan_parser.add_argument("--rules", type=Path, help="JSON file containing custom detection rules")
    scan_parser.add_argument("--redact", action="store_true", help="Include redacted inline text in the report")
    scan_parser.add_argument("--redacted-dir", type=Path, help="Write redacted copies of scanned files here")
    scan_parser.add_argument("--max-file-bytes", type=int, default=1_000_000, help="Maximum file size (default: 1,000,000 bytes)")
    scan_parser.add_argument("--output", type=Path, help="Write JSON report to this path")

    args = parser.parse_args()
    try:
        custom_rules = load_custom_rules(args.rules)
        if args.directory is not None or args.file is not None:
            source_path = args.directory if args.directory is not None else args.file
            files = discover_files(source_path, recursive=args.recursive)
            report = scan_files(
                files,
                custom_rules=custom_rules,
                max_file_bytes=args.max_file_bytes,
                redacted_dir=args.redacted_dir,
            )
        else:
            if args.redacted_dir is not None:
                raise ValueError("--redacted-dir requires --file or --directory")
            findings = scan_text(args.text)
            from .custom_rules import apply_custom_rules
            findings.extend(apply_custom_rules(args.text, custom_rules))
            report = build_report(findings)
            if args.redact:
                report["redacted_text"] = redact_text(args.text, findings)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"privyscan: {error}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\\n", encoding="utf-8")
        except OSError as error:
            print(f"privyscan: cannot write report: {error}", file=sys.stderr)
            return 2
        print(f"Report written to {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
