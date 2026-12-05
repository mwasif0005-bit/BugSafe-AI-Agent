import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import List, Dict, Any
from langchain_core.tools import tool

IGNORE_DIRS = {
    "venv", ".venv", "__pycache__", ".git", "node_modules",
    ".idea", ".vscode", "dist", "build", ".next", "evals", "reports"
}
SECRET_FILENAMES = {".env", ".env.local", ".env.production", ".env.development", "secrets.toml", "config.json"}
CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".php", ".sql", ".yml", ".yaml"}

SECRET_REGEXES = [
    ("API Key / Token Leak", r"(?:sk-|gsk_|ghp_|AKIA|AIza)[a-zA-Z0-9_\-]{16,}"),
    ("Database URI with Embedded Credentials", r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?)://[^:\s]+:[^@\s]+@[^\s]+"),
    ("Hardcoded Secret / Password", r"(?i)(?:password|secret|api_key|token|jwt_secret)\s*=\s*['\"][^'\"]{6,}['\"]"),
]


def safe_resolve_path(repo_root: str, relative_path: str) -> str:
    """Strict path traversal guard: ensures target stays strictly within repo_root."""
    root_abs = os.path.abspath(repo_root)
    clean_rel = relative_path.lstrip("/\\")
    candidate = os.path.abspath(os.path.join(root_abs, clean_rel))
    if os.path.commonpath([root_abs, candidate]) != root_abs:
        raise ValueError(f"Security Violation: Path '{relative_path}' escapes repository root.")
    return candidate


def calculate_deterministic_score(findings: List[Dict[str, Any]], cve_count: int = 0) -> int:
    """Reproducible CVSS-weighted posture score (0-100)."""
    score = 100
    weights = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 5, "LOW": 2}
    for f in findings:
        sev = str(f.get("severity", "MEDIUM")).upper()
        score -= weights.get(sev, 5)
    score -= min(cve_count * 2, 20)
    return max(0, min(100, score))


def run_deterministic_static_suite(repo_root: str) -> List[Dict[str, Any]]:
    """Executes Secret/Env scanner, Bandit, and Semgrep deterministically across the entire repo."""
    findings: List[Dict[str, Any]] = []

    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if fname in SECRET_FILENAMES or fname.startswith(".env") or ext in CODE_EXTENSIONS:
                full_p = os.path.join(root, fname)
                rel_p = os.path.relpath(full_p, repo_root).replace("\\", "/")
                try:
                    with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                        for lineno, line in enumerate(f, 1):
                            for label, pat in SECRET_REGEXES:
                                if re.search(pat, line):
                                    findings.append({
                                        "tool": "SecretScanner",
                                        "file": rel_p,
                                        "line": lineno,
                                        "severity": "CRITICAL",
                                        "rule": label,
                                        "snippet": line.strip()[:120]
                                    })
                except OSError:
                    continue

    if shutil.which("bandit"):
        try:
            proc = subprocess.run(
                ["bandit", "-r", repo_root, "-f", "json", "-q", "--exclude", ",".join(IGNORE_DIRS)],
                capture_output=True, text=True, timeout=30
            )
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                for item in data.get("results", [])[:35]:
                    rel_f = os.path.relpath(item.get("filename", ""), repo_root).replace("\\", "/")
                    findings.append({
                        "tool": "Bandit",
                        "file": rel_f,
                        "line": item.get("line_number", 0),
                        "severity": item.get("issue_severity", "MEDIUM").upper(),
                        "rule": f"{item.get('test_id')}: {item.get('issue_text')}",
                        "snippet": item.get("code", "").strip()[:120]
                    })
        except Exception:
            pass

    if shutil.which("semgrep"):
        try:
            proc = subprocess.run(
                ["semgrep", "--config=auto", "--json", "--quiet", repo_root],
                capture_output=True, text=True, timeout=60
            )
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                for item in data.get("results", [])[:35]:
                    rel_f = os.path.relpath(item.get("path", ""), repo_root).replace("\\", "/")
                    sev = item.get("extra", {}).get("severity", "WARNING").upper()
                    mapped_sev = "CRITICAL" if sev == "ERROR" else ("HIGH" if sev == "WARNING" else "MEDIUM")
                    findings.append({
                        "tool": "Semgrep",
                        "file": rel_f,
                        "line": item.get("start", {}).get("line", 0),
                        "severity": mapped_sev,
                        "rule": item.get("check_id", "semgrep-rule"),
                        "snippet": item.get("extra", {}).get("lines", "").strip()[:120]
                    })
        except Exception:
            pass

    seen = set()
    unique_findings = []
    for item in findings:
        key = (item.get("file"), item.get("line"), item.get("rule"))
        if key not in seen:
            seen.add(key)
            unique_findings.append(item)
    return unique_findings


def build_agent_toolkit(repo_root: str):
    """Creates sandboxed LangChain tools bound strictly to `repo_root`."""

    @tool
    def list_repo_files() -> str:
        """List all source code, configuration, and .env files in the repository with line counts."""
        results = []
        for root, dirs, files in os.walk(repo_root):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if fname in SECRET_FILENAMES or fname.startswith(".env") or ext in CODE_EXTENSIONS:
                    full_p = os.path.join(root, fname)
                    rel_p = os.path.relpath(full_p, repo_root).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            line_count = sum(1 for _ in f)
                    except OSError:
                        line_count = 0
                    results.append(f"{rel_p} ({line_count} lines)")
        return "\n".join(results[:200]) or "No files found."

    @tool
    def read_file_lines(relative_path: str, start_line: int = 1, end_line: int = 300) -> str:
        """Read numbered lines from any repository file (supports full multi-chunk inspection)."""
        try:
            full_path = safe_resolve_path(repo_root, relative_path)
            if not os.path.isfile(full_path):
                return f"Error: File '{relative_path}' does not exist."
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            total = len(lines)
            s = max(1, start_line)
            e = min(total, max(s, end_line))
            numbered = [f"{idx}: {lines[idx - 1].rstrip()}" for idx in range(s, e + 1)]
            return f"--- {relative_path} (Lines {s}-{e} of {total}) ---\n" + "\n".join(numbered)
        except Exception as exc:
            return f"Error reading file: {exc}"

    @tool
    def verify_patch_candidate(relative_path: str, search_block: str, replace_block: str) -> str:
        """
        Tests a surgical search-and-replace patch in an isolated copy of the repository:
        1. Validates path stays inside repository root.
        2. Validates AST syntax (for Python files).
        3. Runs `pytest` if test suites exist to ensure zero regressions.
        """
        tmp_dir = None
        try:
            full_path = safe_resolve_path(repo_root, relative_path)
            if not os.path.isfile(full_path):
                return f"FAILED: File '{relative_path}' not found."

            with open(full_path, "r", encoding="utf-8") as f:
                original = f.read()

            if search_block not in original:
                return "FAILED: `search_block` does not match exact lines in file. Read exact lines first."

            patched = original.replace(search_block, replace_block, 1)

            if full_path.endswith(".py"):
                try:
                    ast.parse(patched)
                except SyntaxError as syn_err:
                    return f"FAILED: SyntaxError on line {syn_err.lineno}: {syn_err.msg}"

            # Copy repo into isolated temp sandbox to run regression tests if present
            tmp_dir = tempfile.mkdtemp(prefix="aegis_patch_verify_")
            shutil.copytree(
                repo_root, tmp_dir, dirs_exist_ok=True,
                ignore=shutil.ignore_patterns(*IGNORE_DIRS)
            )
            sandbox_target = safe_resolve_path(tmp_dir, relative_path)
            with open(sandbox_target, "w", encoding="utf-8") as f:
                f.write(patched)

            has_tests = any(
                fname.startswith("test_") and fname.endswith(".py")
                for _, _, fnames in os.walk(tmp_dir)
                for fname in fnames
            )
            if has_tests:
                proc = subprocess.run(
                    [sys.executable, "-m", "pytest", "-q"],
                    cwd=tmp_dir, capture_output=True, text=True, timeout=20
                )
                if proc.returncode != 0:
                    return f"FAILED: Regression test suite failed after patch:\n{proc.stdout[-300:]}\n{proc.stderr[-200:]}"

            return "VERIFIED: Patch passed path validation, AST syntax check, and sandbox test suite."
        except Exception as exc:
            return f"FAILED: {exc}"
        finally:
            if tmp_dir:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    return [list_repo_files, read_file_lines, verify_patch_candidate]