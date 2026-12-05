from typing import List, Literal, Dict, Any
from pydantic import BaseModel, Field

class CVEFinding(BaseModel):
    package: str
    version: str
    cve_id: str
    summary: str

class TaintFlowRecord(BaseModel):
    file: str
    function: str
    line: int
    severity: str
    vulnerability: str
    sink: str
    trace: str

class AdversarialFinding(BaseModel):
    file_path: str = Field(description="Vulnerable file ka path")
    line_number: int = Field(description="Exact line number jahan flaw hai")
    vulnerability_type: str = Field(description="Vulnerability ka naam (e.g., SQL Injection, Auth Bypass, RCE)")
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    red_team_exploit_poc: str = Field(description="Attacker is flaw ko kaise exploit kar sakta hai (PoC payload/scenario)")
    blue_team_explanation: str = Field(description="Technical explanation ke yeh kyun khatarnak hai aur kaise fix hoga")
    secure_patch_snippet: str = Field(description="Clean, production-ready replacement code snippet")

class VerifiedFilePatch(BaseModel):
    file_path: str
    original_code: str
    patched_full_code: str
    unified_diff: str
    exploit_script: str
    before_patch_output: str
    after_patch_output: str
    breach_proven: bool
    defense_proven: bool
    sandbox_passed: bool
    sandbox_details: str
    attempts_used: int

class EnterpriseAuditReport(BaseModel):
    project_summary: str = Field(description="Project architecture, tech stack, aur overall risk assessment")
    security_score: int = Field(description="0 se 100 ke darmiyan security posture score")
    cve_vulnerabilities: List[CVEFinding] = Field(default_factory=list)
    taint_flows: List[TaintFlowRecord] = Field(default_factory=list)
    topology_graph: Dict[str, Any] = Field(default_factory=dict)
    guardrail_alerts: List[str] = Field(default_factory=list)
    findings: List[AdversarialFinding] = Field(default_factory=list)
    verified_patches: List[VerifiedFilePatch] = Field(default_factory=list)
    executive_recommendations: List[str] = Field(default_factory=list)