from typing import List, Literal
from pydantic import BaseModel, Field

class VulnerabilityItem(BaseModel):
    file_path: str = Field(description="Jis file mein vulnerability ya bug mila hai uska path")
    line_hint: str = Field(description="Code ki wo line ya function jahan masla hai")
    vulnerability_type: str = Field(description="Security flaw ya bug ka naam (e.g., SQL Injection, Hardcoded API Key, XSS)")
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = Field(description="Maslay ki sangeeni (Severity level)")
    explanation: str = Field(description="Aasaan aur clear alfaz mein samjhayein ke yeh masla kyun khatarnak hai")
    secure_fix_code: str = Field(description="Is maslay ko theek karne ke liye secure replacement code")

class AuditReport(BaseModel):
    project_summary: str = Field(description="Poore project ka chota sa overview aur tech stack")
    overall_security_score: int = Field(description="0 se 100 ke darmiyan security score (100 matlab bilkul secure)")
    findings: List[VulnerabilityItem] = Field(description="Saare pakray gaye security flaws aur bugs ki list")
    recommendations: List[str] = Field(description="Future mein project ko mazeed secure banane ke liye top 3 mashwaray")