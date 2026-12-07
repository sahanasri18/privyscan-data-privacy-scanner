"""Local FastAPI interface. Submitted text is processed in memory only."""
from __future__ import annotations
import re
from typing import Any
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from .custom_rules import ALLOWED_SEVERITIES, apply_custom_rules
from .detectors import scan_text
from .redact import redact_text
from .risk import build_report

app=FastAPI(title="PrivyScan API",version="1.0.0",description="Local-first scanning; submitted text is not persisted.")
app.add_middleware(CORSMiddleware,allow_origins=["http://localhost:5173","http://127.0.0.1:5173"],allow_credentials=False,allow_methods=["GET","POST"],allow_headers=["Content-Type"])

class CustomRuleInput(BaseModel):
    id: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,39}$")
    category: str = Field(min_length=1,max_length=80)
    pattern: str = Field(min_length=1,max_length=300)
    severity: str = "medium"

class ScanRequest(BaseModel):
    text: str = Field(max_length=200_000)
    custom_rules: list[CustomRuleInput] = Field(default_factory=list,max_length=30)

@app.get("/health")
def health() -> dict[str,str]:
    return {"status":"ok","service":"privyscan-api"}

@app.post("/api/scan")
def scan(request: ScanRequest) -> dict[str,Any]:
    findings=scan_text(request.text)
    custom=[]
    for rule in request.custom_rules:
        if rule.severity not in ALLOWED_SEVERITIES:
            raise HTTPException(status_code=422,detail=f"Unsupported severity for rule {rule.id}")
        try:
            compiled=re.compile(rule.pattern)
        except re.error as error:
            raise HTTPException(status_code=422,detail=f"Invalid pattern for rule {rule.id}") from error
        custom.extend(apply_custom_rules(request.text,[{"id":rule.id,"category":rule.category.strip(),"severity":rule.severity,"confidence":0.75,"compiled":compiled}]))
    combined=sorted(findings+custom,key=lambda item:(item.start,-(item.end-item.start)))
    selected=[]
    for item in combined:
        if selected and item.start < selected[-1].end:
            continue
        selected.append(item)
    report=build_report(selected)
    safe=[{"category":x.category,"start":x.start,"end":x.end,"severity":x.severity,"confidence":x.confidence,"rule_id":x.rule_id,"masked_value":"*"*min(max(x.end-x.start,4),12)} for x in selected]
    return {"total_findings":report["total_findings"],"risk_score":report["risk_score"],"risk_level":report["risk_level"],"severity_counts":report["severity_counts"],"categories":report["categories"],"findings":safe,"redacted_text":redact_text(request.text,selected),"privacy":{"persisted":False,"raw_matches_returned":False,"note":"Input is processed in memory and is not stored by this API."}}
