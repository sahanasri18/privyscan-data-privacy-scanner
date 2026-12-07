# Detection rules

Phase 1 uses local regular expressions and small validation checks. The confidence values are rule-level estimates, not measured model accuracy.

| Rule ID | Candidate type | Severity | Validation |
|---|---|---|---|
| EMAIL | Email address | Medium | Basic email-shaped pattern |
| PHONE | Phone number | Medium | Common international/national formats; avoids long digit sequences |
| AADHAAR_LIKE | 12-digit Aadhaar-like value | High | Exactly 12 digits with optional spaces or hyphens; format only |
| CREDIT_CARD | Payment-card-like number | High | 13–19 digits and Luhn checksum |
| IP_ADDRESS | IPv4 address | Low | Four octets, each from 0 to 255 |
| API_KEY | Common token patterns | Critical | Prefix and minimum-length checks |
| PASSWORD | Password assignment | Critical | Detects values after password/passwd/pwd labels |

## Important

- These rules are useful for triage and demonstration, not proof of identity or account validity.
- The Aadhaar-like rule does not verify against any government system.
- The payment-card rule does not contact a bank or payment network.
- API-key patterns cover only selected common formats; unknown formats may be missed.
- Phone and email formats vary by region and can produce false positives.
- Detection results should be reviewed before acting on them.
