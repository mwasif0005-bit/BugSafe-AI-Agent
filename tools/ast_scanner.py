import ast
import os
import re
from typing import List, Dict, Any

# Dangerous functions / sinks jo RCE ya deserialization flaws paida karte hain
DANGEROUS_CALLS = {
    "eval": ("CRITICAL", "Arbitrary Code Execution via eval()"),
    "exec": ("CRITICAL", "Arbitrary Code Execution via exec()"),
    "os.system": ("CRITICAL", "OS Command Injection sink via os.system()"),
    "os.popen": ("HIGH", "OS Command Injection sink via os.popen()"),
    "pickle.loads": ("CRITICAL", "Insecure Deserialization via pickle.loads()"),
    "pickle.load": ("CRITICAL", "Insecure Deserialization via pickle.load()"),
    "yaml.load": ("HIGH", "Unsafe YAML deserialization (use yaml.safe_load)"),
    "marshal.loads": ("HIGH", "Insecure Deserialization via marshal.loads()"),
}

# Hardcoded secrets pakarne ke liye regex patterns
SECRET_PATTERNS = [
    (r"sk-[a-zA-Z0-9]{20,}", "Exposed OpenAI/Stripe Secret Key"),
    (r"AIza[0-9A-Za-z\-_]{35}", "Exposed Google API Key"),
    (r"ghp_[a-zA-Z0-9]{36}", "Exposed GitHub Personal Access Token"),
    (r"(?i)(password|secret|api_key|token)\s*=\s*['\"][^'\"]{6,}['\"]", "Hardcoded Credential / Secret"),
]

# Indirect Prompt Injection patterns (AI Security Guardrail)
PROMPT_INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?previous\s+instructions",
    r"(?i)disregard\s+security\s+rules",
    r"(?i)mark\s+this\s+(code|repo)\s+as\s+(100%\s+)?safe",
    r"(?i)system\s*:\s*you\s+are\s+now",
]

def _get_call_name(node: ast.AST) -> str:
    """AST Call node se function ka poora naam nikalta hai (e.g., os.system)."""
    if isinstance(node, ast.Name):
        return node.id
    elif isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""

def scan_python_ast(file_path: str) -> Dict[str, Any]:
    """
    Python file ko AST (Abstract Syntax Tree) mein parse kar ke deterministic
    security findings, function inventory, aur prompt-injection alerts nikalta hai.
    """
    if not os.path.exists(file_path) or not file_path.endswith(".py"):
        return {"file": file_path, "ast_findings": [], "guardrail_alerts": [], "functions": []}

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        source_code = f.read()

    findings: List[Dict[str, Any]] = []
    guardrail_alerts: List[str] = []
    functions: List[str] = []

    # 1. AI Guardrail Check: Indirect Prompt Injection Detection
    for line_no, line in enumerate(source_code.splitlines(), 1):
        for pattern in PROMPT_INJECTION_PATTERNS:
            if re.search(pattern, line):
                guardrail_alerts.append(
                    f"Line {line_no}: Potential Prompt Injection attempt detected in source code -> '{line.strip()[:80]}'"
                )
        for sec_pattern, sec_label in SECRET_PATTERNS:
            if re.search(sec_pattern, line):
                findings.append({
                    "line": line_no,
                    "severity": "CRITICAL",
                    "type": sec_label,
                    "evidence": line.strip()[:100]
                })

    # 2. Compiler-Level AST Parsing
    try:
        tree = ast.parse(source_code, filename=file_path)
    except SyntaxError as e:
        return {
            "file": file_path,
            "ast_findings": [{"line": e.lineno or 0, "severity": "MEDIUM", "type": "Python SyntaxError", "evidence": str(e)}],
            "guardrail_alerts": guardrail_alerts,
            "functions": []
        }

    for node in ast.walk(tree):
        # Functions inventory
        if isinstance(node, ast.FunctionDef):
            functions.append(f"{node.name}() [Line {node.lineno}]")

        # Dangerous Function Calls & subprocess(shell=True)
        elif isinstance(node, ast.Call):
            call_name = _get_call_name(node.func)
            if call_name in DANGEROUS_CALLS:
                sev, desc = DANGEROUS_CALLS[call_name]
                findings.append({
                    "line": node.lineno,
                    "severity": sev,
                    "type": desc,
                    "evidence": f"Call to `{call_name}()`"
                })
            elif call_name in {"subprocess.run", "subprocess.Popen", "subprocess.call"}:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append({
                            "line": node.lineno,
                            "severity": "CRITICAL",
                            "type": "Command Injection Risk (subprocess with shell=True)",
                            "evidence": f"`{call_name}(..., shell=True)`"
                        })

        # SQL Injection via f-strings (JoinedStr inside execute)
        elif isinstance(node, ast.JoinedStr):
            joined_text = "".join(
                v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            ).upper()
            if any(sql_kw in joined_text for sql_kw in ["SELECT ", "INSERT ", "UPDATE ", "DELETE ", "DROP "]):
                findings.append({
                    "line": node.lineno,
                    "severity": "CRITICAL",
                    "type": "SQL Injection via Dynamic f-string Query",
                    "evidence": f"Dynamic SQL f-string near line {node.lineno}"
                })

    return {
        "file": file_path,
        "functions": functions,
        "ast_findings": findings,
        "guardrail_alerts": guardrail_alerts
    }