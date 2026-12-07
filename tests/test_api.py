from fastapi.testclient import TestClient
from privyscan.api import app

client=TestClient(app)

def test_health():
    response=client.get("/health")
    assert response.status_code==200
    assert response.json()["status"]=="ok"

def test_scan_hides_raw_matches_and_redacts():
    secret="alex@example.com"
    response=client.post("/api/scan",json={"text":f"Contact {secret}"})
    assert response.status_code==200
    payload=response.json()
    assert payload["total_findings"]==1
    assert secret not in response.text
    assert "[REDACTED]" in payload["redacted_text"]
    assert payload["privacy"]["persisted"] is False

def test_empty_scan():
    response=client.post("/api/scan",json={"text":""})
    assert response.status_code==200
    assert response.json()["risk_score"]==0

def test_text_limit():
    assert client.post("/api/scan",json={"text":"x"*200001}).status_code==422

def test_custom_rule():
    response=client.post("/api/scan",json={"text":"Code EMP-12345","custom_rules":[{"id":"EMPLOYEE_CODE","category":"Employee code","pattern":r"EMP-\d{5}","severity":"high"}]})
    assert response.status_code==200
    assert response.json()["findings"][0]["rule_id"]=="EMPLOYEE_CODE"
