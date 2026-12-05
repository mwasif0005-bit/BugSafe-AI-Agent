import ast
import os
from typing import Dict, List, Any, Set

IGNORE_DIRS = {"venv", ".venv", "__pycache__", ".git", "node_modules", ".idea", ".vscode", "dist", "build"}

DANGEROUS_SINKS = {
    "os.system": ("Command Injection", "CRITICAL"),
    "subprocess.Popen": ("Command Injection", "CRITICAL"),
    "subprocess.run": ("Command Injection", "HIGH"),
    "subprocess.call": ("Command Injection", "HIGH"),
    "eval": ("Arbitrary Code Execution", "CRITICAL"),
    "exec": ("Arbitrary Code Execution", "CRITICAL"),
    "pickle.loads": ("Insecure Deserialization", "CRITICAL"),
    "yaml.load": ("Unsafe YAML Deserialization", "HIGH"),
}

SQL_SINKS = {"execute", "executemany"}


def _get_call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = []
        curr = node.func
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if isinstance(curr, ast.Name):
            parts.append(curr.id)
        return ".".join(reversed(parts))
    return ""


def _is_dynamic_sql_expr(expr: ast.AST) -> bool:
    """Sirf tab True return kare jab SQL query f-string, + concatenation, ya .format()/% se ban rahi ho."""
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


class TaintVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str):
        self.rel_path = rel_path
        self.current_func = "<module>"
        self.tainted: Set[str] = set()
        self.flows: List[Dict[str, Any]] = []
        self.functions: List[Dict[str, Any]] = []
        self.calls: List[Dict[str, Any]] = []

    def _extract_names(self, node: ast.AST) -> Set[str]:
        names = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name):
                names.add(sub.id)
        return names

    def visit_FunctionDef(self, node: ast.FunctionDef):
        prev_func = self.current_func
        prev_tainted = set(self.tainted)
        self.current_func = node.name

        params = [arg.arg for arg in node.args.args if arg.arg not in {"self", "cls"}]
        self.tainted.update(params)

        self.functions.append({
            "file": self.rel_path,
            "name": node.name,
            "line": node.lineno,
            "params": params
        })

        self.generic_visit(node)
        self.current_func = prev_func
        self.tainted = prev_tainted

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self.visit_FunctionDef(node)  # type: ignore

    def visit_Assign(self, node: ast.Assign):
        rhs_names = self._extract_names(node.value)
        is_user_input = False
        if isinstance(node.value, ast.Call):
            cname = _get_call_name(node.value)
            if any(k in cname for k in ("input", "request.", "form", "args", "json", "getenv", "argv")):
                is_user_input = True

        if is_user_input or (rhs_names & self.tainted):
            for target in node.targets:
                for name in self._extract_names(target):
                    self.tainted.add(name)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        func_name = _get_call_name(node)
        if func_name:
            self.calls.append({
                "file": self.rel_path,
                "caller": self.current_func,
                "callee": func_name,
                "line": node.lineno
            })

        # 1. Dangerous Execution Sinks
        if func_name in DANGEROUS_SINKS:
            vuln_type, severity = DANGEROUS_SINKS[func_name]
            arg_names = set()
            for arg in node.args:
                arg_names.update(self._extract_names(arg))
            tainted_vars = arg_names & self.tainted
            if tainted_vars or any(isinstance(a, ast.JoinedStr) for a in node.args):
                src_label = ", ".join(sorted(tainted_vars)) if tainted_vars else "dynamic_expr"
                self.flows.append({
                    "file": self.rel_path,
                    "function": self.current_func,
                    "line": node.lineno,
                    "severity": severity,
                    "vulnerability": vuln_type,
                    "sink": func_name,
                    "trace": f"Input({src_label}) -> {self.current_func}() -> {func_name}() [Line {node.lineno}]"
                })

        # 2. SQL Injection Sink (Parameterized queries ko safe maanein)
        short_name = func_name.split(".")[-1] if func_name else ""
        if short_name in SQL_SINKS and node.args:
            query_arg = node.args[0]
            if _is_dynamic_sql_expr(query_arg):
                tainted_vars = self._extract_names(query_arg) & self.tainted
                src_label = ", ".join(sorted(tainted_vars)) if tainted_vars else "dynamic_sql"
                self.flows.append({
                    "file": self.rel_path,
                    "function": self.current_func,
                    "line": node.lineno,
                    "severity": "CRITICAL",
                    "vulnerability": "SQL Injection Sink",
                    "sink": func_name,
                    "trace": f"Input({src_label}) -> {self.current_func}() -> {func_name}() [Line {node.lineno}]"
                })

        self.generic_visit(node)


def build_project_taint_graph(directory: str) -> Dict[str, Any]:
    scanned_files: List[str] = []
    all_functions: List[Dict[str, Any]] = []
    all_taint_flows: List[Dict[str, Any]] = []
    all_calls: List[Dict[str, Any]] = []

    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for fname in files:
            if not fname.endswith(".py"):
                continue
            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, directory)
            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    source = f.read()
                tree = ast.parse(source, filename=rel_path)
            except Exception:
                continue

            scanned_files.append(rel_path)
            visitor = TaintVisitor(rel_path)
            visitor.visit(tree)
            all_functions.extend(visitor.functions)
            all_taint_flows.extend(visitor.flows)
            all_calls.extend(visitor.calls)

    # Build Vis.js Topology Nodes & Edges
    nodes: List[Dict[str, Any]] = [
        {"id": "ROOT", "label": "Target Codebase", "type": "root"}
    ]
    edges: List[Dict[str, Any]] = []

    for rel_path in scanned_files:
        nodes.append({"id": rel_path, "label": os.path.basename(rel_path), "type": "file"})
        edges.append({"source": "ROOT", "target": rel_path, "type": "contains"})

    func_lookup: Dict[str, str] = {}
    for fn in all_functions:
        fn_id = f"{fn['file']}::{fn['name']}"
        func_lookup[fn["name"]] = fn_id
        nodes.append({"id": fn_id, "label": f"{fn['name']}()", "type": "function"})
        edges.append({"source": fn["file"], "target": fn_id, "type": "defines"})

    cross_file_edges: List[Dict[str, Any]] = []
    for call in all_calls:
        callee_short = call["callee"].split(".")[-1]
        if callee_short in func_lookup:
            caller_id = f"{call['file']}::{call['caller']}" if call["caller"] != "<module>" else call["file"]
            callee_id = func_lookup[callee_short]
            if caller_id != callee_id:
                edges.append({"source": caller_id, "target": callee_id, "type": "calls"})
                cross_file_edges.append({"from": caller_id, "to": callee_id, "line": call["line"]})

    for idx, tf in enumerate(all_taint_flows):
        vuln_id = f"VULN::{tf['file']}::{tf['line']}::{idx}"
        nodes.append({"id": vuln_id, "label": f"{tf['vulnerability']} (L{tf['line']})", "type": "vulnerability"})
        fn_id = f"{tf['file']}::{tf['function']}"
        parent_node = fn_id if tf["function"] != "<module>" else tf["file"]
        edges.append({"source": parent_node, "target": vuln_id, "type": "taint_sink"})

    unique_nodes = []
    seen_node_ids = set()
    for node in nodes:
        if node["id"] not in seen_node_ids:
            seen_node_ids.add(node["id"])
            unique_nodes.append(node)

    return {
        "scanned_files": scanned_files,
        "functions": all_functions,
        "taint_flows": all_taint_flows,
        "cross_file_calls": cross_file_edges,
        "topology": {
            "nodes": unique_nodes,
            "edges": edges
        }
    }