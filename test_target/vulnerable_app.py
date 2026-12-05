import os
import sqlite3
import subprocess
import ipaddress
import time
import hmac
import hashlib
import base64
import threading
import platform
from collections import defaultdict
from typing import Dict, List, Tuple, Any

# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------
# Load Stripe secret key (or generate a temporary one if not set)
_STRIPE_SECRET_KEY = os.getenv('STRIPE_SECRET_KEY')
if not _STRIPE_SECRET_KEY:
    # In a real deployment this must be a securely stored secret.
    # For testing / sandbox purposes we generate a deterministic fallback.
    _STRIPE_SECRET_KEY = hashlib.sha256(b'default_test_key').hexdigest()

# Admin users – in production this would be looked up from a DB or directory.
_ADMIN_USERS = {user.strip().lower() for user in os.getenv('ADMIN_USERS', 'admin').split(',') if user}

# ----------------------------------------------------------------------
# Token handling (HMAC‑based simple token)
# ----------------------------------------------------------------------
def _sign_username(username: str) -> str:
    """Create a signed token for a given username."""
    mac = hmac.new(_STRIPE_SECRET_KEY.encode(), username.encode(), hashlib.sha256)
    token = base64.urlsafe_b64encode(mac.digest()).rstrip(b'=').decode()
    return f"{username}:{token}"

def verify_token(token: str, username: str) -> bool:
    """
    Verify that the supplied token was generated for the given username.
    The token format is ``<username>:<signature>``.
    """
    try:
        token_user, token_sig = token.split(':', 1)
    except ValueError:
        return False
    if token_user != username:
        return False
    expected = _sign_username(username)
    # constant‑time comparison
    return hmac.compare_digest(expected, token)

def generate_token(username: str) -> str:
    """Convenient helper to create a token for internal use."""
    return _sign_username(username)

# ----------------------------------------------------------------------
# Authorization helpers
# ----------------------------------------------------------------------
def is_admin(username: str) -> bool:
    """Return True if the user is listed in the admin set."""
    return username.lower() in _ADMIN_USERS

# ----------------------------------------------------------------------
# Rate‑limiting infrastructure for ping_server
# ----------------------------------------------------------------------
_RATE_LIMIT = 5          # max requests
_RATE_WINDOW = 60        # seconds
_rate_limit_store: Dict[str, List[float]] = defaultdict(list)
_rate_limit_lock = threading.Lock()

def _is_rate_limited(user_id: str) -> bool:
    now = time.time()
    with _rate_limit_lock:
        timestamps = _rate_limit_store[user_id]
        # Keep only timestamps within the window
        timestamps = [t for t in timestamps if now - t < _RATE_WINDOW]
        _rate_limit_store[user_id] = timestamps
        return len(timestamps) >= _RATE_LIMIT

def _record_request(user_id: str) -> None:
    now = time.time()
    with _rate_limit_lock:
        _rate_limit_store[user_id].append(now)

# ----------------------------------------------------------------------
# Secure user data retrieval
# ----------------------------------------------------------------------
def get_user_data(username: str, requester: str, auth_token: str) -> List[Tuple[Any, ...]]:
    """
    Retrieve user data after authenticating and authorizing the requester.

    Args:
        username: Target user whose data is requested.
        requester: Username of the caller.
        auth_token: Authentication token for the caller.

    Returns:
        List of rows from the users table.

    Raises:
        PermissionError: If authentication fails or requester lacks permission.
    """
    if not verify_token(auth_token, requester):
        raise PermissionError("Invalid authentication token.")

    if requester != username and not is_admin(requester):
        raise PermissionError("Insufficient permissions to access user data.")

    conn = sqlite3.connect("users.db")
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        return cursor.fetchall()
    finally:
        conn.close()

# ----------------------------------------------------------------------
# Secure ping utility with authentication and rate limiting
# ----------------------------------------------------------------------
def _build_ping_command(ip_address: str) -> List[str]:
    """
    Build a platform‑appropriate ping command without invoking a shell.
    """
    system = platform.system().lower()
    if system == "windows":
        # Windows ping sends 4 echo requests by default; use -n for count
        return ["ping", "-n", "4", ip_address]
    else:
        # Unix‑like systems use -c for count
        return ["ping", "-c", "4", ip_address]

def ping_server(ip_address: str, requester: str, auth_token: str) -> str:
    """
    Ping a host after verifying the caller and applying rate limiting.

    Args:
        ip_address: Target IP address.
        requester: Username of the caller.
        auth_token: Authentication token for the caller.

    Returns:
        The stdout of the ping command if successful.

    Raises:
        PermissionError: If authentication fails.
        RuntimeError: If the caller exceeds the rate limit.
        ValueError: If the IP address format is invalid.
        subprocess.CalledProcessError: If the ping command fails.
    """
    # Authentication
    if not verify_token(auth_token, requester):
        raise PermissionError("Invalid authentication token.")

    # Rate limiting
    if _is_rate_limited(requester):
        raise RuntimeError("Rate limit exceeded. Try again later.")
    _record_request(requester)

    # Validate IP address format
    try:
        ipaddress.ip_address(ip_address)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {ip_address}") from exc

    # Execute ping without a shell
    cmd = _build_ping_command(ip_address)
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        # Return stderr for diagnostic purposes
        raise subprocess.CalledProcessError(
            result.returncode, cmd, output=result.stdout, stderr=result.stderr
        )
    return result.stdout

# ----------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------
__all__ = [
    "generate_token",
    "verify_token",
    "is_admin",
    "get_user_data",
    "ping_server",
]