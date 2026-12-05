import ast
import os
import subprocess
import sys
import tempfile
from typing import Dict, Any

def verify_patch_in_sandbox(patched_code: str, verification_test_code: str = "") -> Dict[str, Any]:
    """
    Patched code ko ek isolated temporary directory mein compile aur test karta hai.
    1. Syntax validation (AST compile check)
    2. Agar verification_test_code diya gaya ho toh usay 5-second timeout ke saath execute karta hai.
    """
    # Step 1: Compiler Syntax Check
    try:
        ast.parse(patched_code)
    except SyntaxError as e:
        return {
            "passed": False,
            "stage": "SYNTAX_CHECK",
            "details": f"SyntaxError at line {e.lineno}: {e.msg}"
        }

    # Step 2: Isolated Subprocess Test Execution
    with tempfile.TemporaryDirectory(prefix="aegis_sandbox_") as sandbox_dir:
        target_file = os.path.join(sandbox_dir, "patched_module.py")
        with open(target_file, "w", encoding="utf-8") as f:
            f.write(patched_code)

        # Agar Red-Team / Verifier ne test script banayi hai toh usay run karein
        if verification_test_code.strip():
            test_file = os.path.join(sandbox_dir, "test_security.py")
            with open(test_file, "w", encoding="utf-8") as f:
                f.write(verification_test_code)

            try:
                proc = subprocess.run(
                    [sys.executable, test_file],
                    cwd=sandbox_dir,
                    capture_output=True,
                    text=True,
                    timeout=5  # Strict 5-second sandbox timeout
                )
                if proc.returncode == 0:
                    return {
                        "passed": True,
                        "stage": "SANDBOX_EXECUTION",
                        "details": proc.stdout.strip() or "All security assertions passed!"
                    }
                else:
                    return {
                        "passed": False,
                        "stage": "SANDBOX_EXECUTION",
                        "details": (proc.stderr or proc.stdout).strip()[:400]
                    }
            except subprocess.TimeoutExpired:
                return {
                    "passed": False,
                    "stage": "SANDBOX_TIMEOUT",
                    "details": "Execution timed out (>5s) inside sandbox."
                }
            except Exception as e:
                return {
                    "passed": False,
                    "stage": "SANDBOX_ERROR",
                    "details": str(e)
                }

    return {
        "passed": True,
        "stage": "SYNTAX_CHECK",
        "details": "Code compiled cleanly with zero syntax errors."
    }