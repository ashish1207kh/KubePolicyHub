"""KubePolicyHub — Offline Kubernetes Manifest Policy Validator."""
import re
from pathlib import Path
from typing import Any, Dict, List
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

app = FastAPI(title="KubePolicyHub API", version="1.0.0")
UI_PATH = Path(__file__).parent / "ui.html"


def validate_manifest(content: str) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    if re.search(r"privileged\s*:\s*true", content, re.I):
        findings.append({"rule": "KP-001", "severity": "critical", "issue": "Container runs in privileged mode", "remediation": "Set securityContext.privileged: false."})
    if not re.search(r"runAsNonRoot\s*:\s*true", content, re.I):
        findings.append({"rule": "KP-002", "severity": "high", "issue": "runAsNonRoot: true not set", "remediation": "Enforce non-root execution in securityContext."})
    if not re.search(r"readOnlyRootFilesystem\s*:\s*true", content, re.I):
        findings.append({"rule": "KP-003", "severity": "medium", "issue": "readOnlyRootFilesystem not enabled", "remediation": "Mount root filesystem read-only and use emptyDir for temp files."})
    if not re.search(r"limits\s*:", content, re.I):
        findings.append({"rule": "KP-004", "severity": "medium", "issue": "Missing CPU/memory resource limits", "remediation": "Define resources.limits for predictable scheduling and DoS protection."})
    if re.search(r"hostNetwork\s*:\s*true", content, re.I) or re.search(r"hostPID\s*:\s*true", content, re.I):
        findings.append({"rule": "KP-005", "severity": "critical", "issue": "Shares hostNetwork or hostPID namespace", "remediation": "Remove hostNetwork/hostPID unless strictly required."})
    if re.search(r"namespace\s*:\s*default", content, re.I):
        findings.append({"rule": "KP-006", "severity": "low", "issue": "Workload deployed into default namespace", "remediation": "Use a dedicated namespace with NetworkPolicy."})

    deduction = sum({"critical": 30, "high": 20, "medium": 10, "low": 5}[f["severity"]] for f in findings)
    return {"score": max(0, 100 - deduction), "findings": findings, "finding_count": len(findings), "note": "Offline static analysis only — never connects to any cluster."}


class ManifestReq(BaseModel):
    manifest_yaml: str = Field(..., min_length=4, max_length=200000)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return HTMLResponse(UI_PATH.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "KubePolicyHub", "version": "1.0.0"}


@app.post("/api/validate")
def validate(req: ManifestReq):
    return validate_manifest(req.manifest_yaml)
