import os
import re
import requests
from typing import List, Dict, Any

OSV_API_URL = "https://api.osv.dev/v1/querybatch"

def parse_requirements_txt(directory_path: str) -> List[Dict[str, str]]:
    """
    Project ke andar requirements.txt dhund kar packages aur unke versions nikalta hai.
    """
    req_path = os.path.join(directory_path, "requirements.txt")
    packages = []
    if not os.path.exists(req_path):
        return packages

    with open(req_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Match formats like requests==2.25.0 or flask>=1.0
            match = re.match(r"^([a-zA-Z0-9_\-]+)\s*(?:==|>=|<=|~=|!=)\s*([a-zA-Z0-9\.\-]+)", line)
            if match:
                packages.append({
                    "name": match.group(1).lower(),
                    "version": match.group(2),
                    "ecosystem": "PyPI"
                })
            else:
                # Agar version na likha ho toh sirf package naam lein
                pkg_name = re.split(r"[<>=!~;\s]", line)[0].strip()
                if pkg_name:
                    packages.append({
                        "name": pkg_name.lower(),
                        "version": "",
                        "ecosystem": "PyPI"
                    })
    return packages

def scan_live_cves(directory_path: str) -> List[Dict[str, Any]]:
    """
    Google OSV (Open Source Vulnerabilities) API ko live call kar ke installed packages
    mein maujood real-world CVEs aur security advisories nikalta hai.
    """
    packages = parse_requirements_txt(directory_path)
    if not packages:
        return []

    queries = []
    for pkg in packages:
        query: Dict[str, Any] = {
            "package": {
                "name": pkg["name"],
                "ecosystem": pkg["ecosystem"]
            }
        }
        if pkg["version"]:
            query["version"] = pkg["version"]
        queries.append(query)

    try:
        response = requests.post(OSV_API_URL, json={"queries": queries}, timeout=10)
        response.raise_for_status()
        results = response.json().get("results", [])

        cve_findings = []
        for idx, res in enumerate(results):
            vulns = res.get("vulns", [])
            if vulns:
                pkg_info = packages[idx]
                for v in vulns[:3]:  # Har package ke top 3 latest CVEs lein
                    cve_id = v.get("id", "UNKNOWN-ID")
                    summary = v.get("summary", "Known security vulnerability in package version.")
                    cve_findings.append({
                        "package": pkg_info["name"],
                        "version": pkg_info["version"] or "unspecified",
                        "cve_id": cve_id,
                        "summary": summary
                    })
        return cve_findings
    except Exception as e:
        return [{"error": f"OSV Threat Intel API error: {str(e)}"}]