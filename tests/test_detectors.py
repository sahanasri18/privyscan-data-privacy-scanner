from privyscan.detectors import scan_text


def test_detects_email_and_api_key():
    findings = scan_text("Reach me at alex@example.com. Token: sk-1234567890abcdefghijklmnop")
    assert {item.rule_id for item in findings} == {"EMAIL", "API_KEY"}


def test_detects_password_value_only():
    text = "password=supersecret"
    finding, = scan_text(text)
    assert finding.rule_id == "PASSWORD"
    assert finding.value == "supersecret"
    assert text[finding.start:finding.end] == "supersecret"


def test_rejects_invalid_ipv4_and_non_luhn_card():
    findings = scan_text("Bad IP 999.1.1.1 and card 4111 1111 1111 1112")
    assert findings == []


def test_detects_valid_ipv4_and_luhn_card():
    findings = scan_text("Host 192.168.1.10 card 4111 1111 1111 1111")
    assert {item.rule_id for item in findings} == {"IP_ADDRESS", "CREDIT_CARD"}


def test_aadhaar_like_is_format_only():
    findings = scan_text("Reference 1234 5678 9012")
    assert findings[0].rule_id == "AADHAAR_LIKE"


def test_non_string_input_raises():
    try:
        scan_text(None)
    except TypeError as error:
        assert "string" in str(error)
    else:
        raise AssertionError("Expected TypeError")
