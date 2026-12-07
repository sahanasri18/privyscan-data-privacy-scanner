# Phase 2 — Batch scanning and privacy controls

## Capabilities

- Scan one supported text file or a directory of supported text files.
- Opt in to recursive directory traversal.
- Load custom regular-expression rules from a JSON file.
- Write redacted copies to a separate output directory.
- Generate a JSON report with per-file counts, severity totals, category totals and risk scores.
- Skip files above the configured size limit, binary-looking files and unreadable/non-UTF-8 files.

## CLI examples

```bash
# Scan one file
privyscan scan --file examples/sample_input.txt

# Scan a folder and its subfolders
privyscan scan --directory ./data --recursive --output reports/scan.json

# Add custom rules and save redacted copies separately
privyscan scan --directory ./data --rules examples/custom-rules.json --redacted-dir ./redacted --output reports/scan.json
```

The default maximum file size is 1,000,000 bytes. Change it with `--max-file-bytes`. Supported extensions are listed in `file_scanner.py`; unsupported file types are ignored. Directory recursion is opt-in.

## Custom rule format

The JSON file must contain an array. Each rule has:
- `id`: unique uppercase identifier, 2–40 characters
- `category`: human-readable category, up to 80 characters
- `pattern`: Python regular expression, up to 300 characters
- `severity`: `low`, `medium`, `high` or `critical`

See [custom-rules.json](../examples/custom-rules.json). Only load rules you trust. Regular expressions are executed locally against file contents; avoid complex nested repetition patterns that could take excessive time.

## Privacy and safety choices

- Batch reports deliberately omit matched raw values. They retain category, rule ID, severity and character offsets.
- Redacted copies are written separately; original files are not modified.
- Redacted output filenames include a short path-derived suffix to reduce collisions.
- Symbolic links are excluded from directory discovery.
- Files larger than the configured limit and files that appear binary are skipped.
- Scanning is local. There is no upload, telemetry or external API call.

## Limitations

This is a local pattern scanner, not a full document parser, antivirus tool, compliance certification or guarantee of complete detection. Pattern rules can miss unusual formats and may flag ordinary text. Review findings before taking action. Use synthetic data for demonstrations.
