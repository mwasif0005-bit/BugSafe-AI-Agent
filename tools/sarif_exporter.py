import json
import os
import re
from typing import Dict, Any
from agents.schemas import EnterpriseAuditReport

SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SEVERITY_TO_SECURITY_SCORE = {
    "CRITICAL": "9.5",
    "HIGH": "7.8",
    "MEDIUM": "5.3",
    "LOW": "3.1",
}

VULN_TO_CWE = {
    "sql injection": "CWE-89",
    "command injection": "CWE-78",
    "hardcoded secret": "CWE-798",
    "secret": "CWE-798",
    "path traversal": "CWE-22",
    "ssrf": "CWE-918",
    "xss": "CWE-79",
    "deserialization": "CWE-502",
    "auth bypass": "CWE-287",
    "code injection": "CWE-94",
}


def _slugify_rule_id(vuln_type: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9]+", "-", vuln_type.strip().upper()).strip("-")
    return f"AEGIS-{clean or 'SEC-001'}"


def _infer_cwe(vuln_type: str) -> str:
    lower = vuln_type.lower()
    for key, cwe in VULN_TO_CWE.items():
        if key in lower:
            return cwe
    return "CWE-693"


def export_report_to_sarif(report: EnterpriseAuditReport, repo_root: str) -> Dict[str, Any]:
    """Converts EnterpriseAuditReport into OASIS SARIF v2.1.0 compliant JSON dict."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results = []

    for finding in report.findings:
        sev = str(finding.severity).upper()
        level = SEVERITY_TO_SARIF_LEVEL.get(sev, "warning")
        sec_score = SEVERITY_TO_SECURITY_SCORE.get(sev, "5.0")
        rule_id = _slugify_rule_id(finding.vulnerability_type)
        cwe_id = _infer_cwe(finding.vulnerability_type)

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": finding.vulnerability_type.replace(" ", ""),
                "shortDescription": {"text": finding.vulnerability_type},
                "fullDescription": {"text": finding.blue_team_explanation[:500]},
                "help": {
                    "text": f"Remediation:\n{finding.blue_team_explanation}\n\nSecure Patch:\n{finding.secure_patch_snippet}",
                    "markdown": (
                        f"### Root Cause & Remediation\n{finding.blue_team_explanation}\n\n"
                        f"### Recommended Secure Patch\n```python\n{finding.secure_patch_snippet}\n```"
                    ),
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "external/cwe/" + cwe_id.lower()],
                    "security-severity": sec_score,
                    "precision": "very-high",
                },
            }

        rel_uri = finding.file_path.replace("\\", "/")
        if os.path.isabs(rel_uri):
            try:
                rel_uri = os.path.relpath(rel_uri, repo_root).replace("\\", "/")
            except ValueError:
                rel_uri = os.path.basename(rel_uri)
        rel_uri = rel_uri.lstrip("./")

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": (
                    f"[{sev}] {finding.vulnerability_type}: {finding.red_team_exploit_poc[:350]} "
                    f"Fix: {finding.blue_team_explanation[:250]}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": rel_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": max(1, int(finding.line_number or 1)),
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": f"{rule_id}:{rel_uri}:{finding.line_number}"
            },
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BUGSAFE AI",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/aegis-sentinel/bugsafe-ai",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "securityScore": report.security_score,
                            "totalFindings": len(results),
                            "cveCount": len(report.cve_vulnerabilities),
                        },
                    }
                ],
            }
        ],
    }


def write_sarif_file(report: EnterpriseAuditReport, repo_root: str, output_path: str) -> str:
    sarif_data = export_report_to_sarif(report, repo_root)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sarif_data, f, indent=2)
    return os.path.abspath(output_path)