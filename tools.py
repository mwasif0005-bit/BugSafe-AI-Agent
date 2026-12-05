import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from langchain_core.tools import tool

IGNORE_DIRS = {"venv", ".venv", "__pycache__", ".git", "node_modules",
               ".idea", ".vscode", "dist", "build"}
IGNORE_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                "poetry.lock", "Pipfile.lock"}
ALLOWED_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx",
                      ".html", ".php", ".sql", ".yml", ".yaml"}
MAX_FILE_BYTES = 200_000   # skip huge files
CHUNK_LINES = 150          # lines returned per read


def is_scannable(name: str) -> bool:
    lower = name.lower()
    if name in IGNORE_FILES or lower.endswith((".min.js", ".min.css")):
        return False
    # Fix: ".env" has no extension in Python, so match by name
    if lower == ".env" or lower.startswith(".env.") or lower == "dockerfile":
        return True
    return Path(name).suffix.lower() in ALLOWED_EXTENSIONS


def resolve_inside(root: str, path: str) -> Path:
    """Return the resolved path only if it stays inside root."""
    root_p = Path(root).resolve()
    p = Path(path)
    p = p.resolve() if p.is_absolute() else (root_p / p).resolve()
    if p != root_p and root_p not in p.parents:
        raise ValueError(f"Path escapes project root: {path}")
    return p


def redact_env_line(line: str) -> str:
    """Never send real secret values to the LLM."""
    return re.sub(r"^(\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*).+$", r"\1<REDACTED>", line)


def clone_github_repo(repo_url: str) -> str:
    parsed = urlparse(repo_url)
    if parsed.scheme != "https" or parsed.netloc != "github.com":
        raise ValueError("Only https://github.com/... URLs are allowed.")
    temp_dir = tempfile.mkdtemp(prefix="sentinel_repo_")
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, temp_dir],
            check=True, capture_output=True, text=True, timeout=120,
        )
        return temp_dir
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise RuntimeError(f"Could not clone repository: {e}")


@tool
def list_project_files(root: str) -> list[str]:
    """List scannable code files in a project, as paths relative to root."""
    root_p = Path(root).resolve()
    if not root_p.is_dir():
        return []
    found = []
    for current, dirs, files in os.walk(root_p):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for name in files:
            full = Path(current) / name
            if is_scannable(name) and full.stat().st_size <= MAX_FILE_BYTES:
                found.append(str(full.relative_to(root_p)))
    return sorted(found)


@tool
def read_file_chunk(root: str, relative_path: str,
                    start_line: int = 1, end_line: int = CHUNK_LINES) -> str:
    """Read numbered lines [start_line, end_line] of a file inside root."""
    try:
        path = resolve_inside(root, relative_path)
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception as e:
        return f"ERROR: {e}"

    is_env = path.name.lower().startswith(".env")
    start = max(1, start_line)
    end = min(len(lines), end_line, start + CHUNK_LINES - 1)
    body = []
    for i in range(start, end + 1):
        line = redact_env_line(lines[i - 1]) if is_env else lines[i - 1]
        body.append(f"{i}: {line}")
    return f"FILE: {relative_path} (lines {start}-{end} of {len(lines)})\n" + "\n".join(body)