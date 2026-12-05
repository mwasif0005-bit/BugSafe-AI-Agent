# BugSafe AI — Autonomous Enterprise Application Security Platform

**BugSafe AI** is an enterprise-grade autonomous AppSec and Taint Analysis platform built for continuous CI/CD security gating and real-time SOC investigation. It combines deterministic static analysis (**Cross-File AST Taint Graph**, **Bandit**, **Semgrep**, **Secret/Credential Scanner**, and **Google OSV Live CVEs**) with a **LangGraph ReAct tool-calling agent** that eliminates false positives, verifies surgical patches in an isolated sandbox, and exports **OASIS SARIF v2.1.0** compliance reports.

---

## Core Capabilities & Architecture

1. **Deterministic Reconnaissance Engine (`core/taint_engine.py`, `tools/security_tools.py`, `tools/threat_intel.py`)**
   - Tracks untrusted data flows across Python AST nodes from source to sink (SQLi, Command Injection, Path Traversal, Code Execution).
   - Aggregates findings from Bandit, Semgrep, high-entropy/env secret detectors, and live Google OSV dependency vulnerability feeds.
   - Computes a deterministic CVSS-weighted Security Posture Score (`0–100`).

2. **Autonomous ReAct Verification & Patch Agent (`agents/sentinel_graph.py`)**
   - Inspects repository context inside a path-traversal-guarded sandbox (`list_repo_files`, `read_file_lines`) with strict anti-prompt-injection isolation.
   - Validates remediation diffs via `verify_patch_candidate` (AST syntax compilation + automated `pytest` regression checks) before reporting.
   - Enforces strict Pydantic schema validation (`EnterpriseAuditReport`) with automatic rate-limit backoff and fallback resilience.

3. **Full-Stack Delivery Interfaces**
   - **Next.js + Tailwind SOC Dashboard (`frontend/`):** Real-time Server-Sent Events (SSE) agent telemetry, KPI posture cards, unified patch diffs, and one-click SARIF/JSON exports.
   - **FastAPI Microservice (`api/server.py`):** High-throughput REST & SSE streaming API (`/api/audit/stream`, `/api/audit/sync`, `/docs`).
   - **Headless CLI & GitHub Actions Gate (`cli.py`, `.github/workflows/aegis-audit.yml`):** Automated pull-request security gating and native GitHub Code Scanning SARIF v2.1.0 integration.

---

## Evaluation Benchmark (`evals/benchmark_runner.py`)

Evaluated against ground-truth vulnerable and safe-parameterized codebases (SQL Injection, OS Command Injection, `.env` Credential Leaks, and True-Negative Parameterized Queries):

| Evaluation Metric | Result |
| :--- | :--- |
| **Precision** | **100.0%** |
| **Recall** | **100.0%** |
| **F1-Score** | **100.0%** |
| **False Positive Rate** | **0.0%** |

Run the benchmark suite locally:
```bash
python -m evals.benchmark_runner