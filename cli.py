import argparse
import json
import os
import sys
from agents.sentinel_graph import build_aegis_graph
from tools.sarif_exporter import write_sarif_file

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def main():
    parser = argparse.ArgumentParser(
        prog="aegis-sentinel",
        description="BUGSAFE AI — Autonomous Enterprise Application Security Auditor",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to the repository or directory to audit",
    )
    parser.add_argument(
        "--sarif",
        default="",
        help="Optional output path for OASIS SARIF v2.1.0 report (e.g. reports/aegis.sarif)",
    )
    parser.add_argument(
        "--json",
        default="",
        help="Optional output path for full structured JSON report",
    )
    parser.add_argument(
        "--fail-on",
        choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="CRITICAL",
        help="Exit with non-zero code if findings at or above this severity exist (default: CRITICAL)",
    )
    args = parser.parse_args()

    target_dir = os.path.abspath(args.target)
    if not os.path.isdir(target_dir):
        print(f"[ERROR] Target directory does not exist: {target_dir}", file=sys.stderr)
        sys.exit(2)

    def log_event(agent: str, msg: str):
        print(f"[{agent}] {msg}")

    print(f"=== BUGSAFE AI ENTERPRISE AUDIT: {target_dir} ===")
    graph = build_aegis_graph(event_callback=log_event)
    state = graph.invoke({"target_directory": target_dir})
    report = state["final_report"]

    if args.sarif:
        sarif_path = write_sarif_file(report, target_dir, args.sarif)
        print(f"[EXPORT] SARIF v2.1.0 report written to: {sarif_path}")

    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report.model_dump(), f, indent=2)
        print(f"[EXPORT] Structured JSON report written to: {os.path.abspath(args.json)}")

    print("\n=== AUDIT SUMMARY ===")
    print(f"Security Score : {report.security_score}/100")
    print(f"Findings       : {len(report.findings)}")
    print(f"Live CVEs      : {len(report.cve_vulnerabilities)}")
    print(f"Verified Patch : {len(report.verified_patches)}")

    for idx, f in enumerate(report.findings, 1):
        print(f"  {idx}. [{f.severity}] {f.vulnerability_type} -> {f.file_path}:{f.line_number}")

    if args.fail_on != "NONE":
        threshold = SEVERITY_RANK[args.fail_on]
        blocking = [
            f for f in report.findings
            if SEVERITY_RANK.get(str(f.severity).upper(), 0) >= threshold
        ]
        if blocking:
            print(
                f"\n[SECURITY GATE FAILED] {len(blocking)} finding(s) met or exceeded severity threshold '{args.fail_on}'."
            )
            sys.exit(1)

    print("\n[SECURITY GATE PASSED] Repository cleared policy threshold.")
    sys.exit(0)


if __name__ == "__main__":
    main()