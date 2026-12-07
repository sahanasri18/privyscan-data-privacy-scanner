# Architecture — Phase 1

```mermaid
flowchart LR
    A[Text input] --> B[Pattern detectors]
    B --> C[Findings with offsets]
    C --> D[Risk scorer]
    C --> E[Redactor]
    D --> F[JSON report]
    E --> F
```

## Modules

- `detectors.py`: named regular-expression rules, confidence labels, source offsets, IPv4 range checks and Luhn validation for payment-card-like candidates.
- `risk.py`: deterministic severity weights and a capped 0–100 score.
- `redact.py`: replaces detected spans from right to left to preserve offsets.
- `cli.py`: reads inline text or a UTF-8 text file and emits JSON.

## Data handling

Phase 1 runs locally and does not send input to a server. The CLI does not save raw input by default. Use synthetic examples for demonstrations. Do not commit real personal data, credentials, or customer records.

## Known limitations

- Pattern matching can produce false positives and false negatives.
- Names and street addresses are not reliably identified in this rules-only phase.
- Aadhaar-like detection checks only a 12-digit format; it does not verify an Aadhaar number.
- Payment-card detection applies a length check and Luhn checksum, not issuer or account validation.
- A risk score is a prioritisation aid, not a formal privacy or security assessment.
