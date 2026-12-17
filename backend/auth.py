"""
Module 4 - Backend: authentication and sessions.

* The password is never stored in plain text. We store a salted PBKDF2-SHA256
  hash (200,000 iterations). At login, the typed password is hashed the same
  way and the two hashes are compared in constant time.
* A successful login returns a random session token. Every protected API
  request must send it:  Authorization: Bearer <token>
* The user's role comes from the session, so the browser cannot fake it.
* Brute-force protection: 5 failed logins from one address within 5 minutes
  lock logins from that address for 5 minutes.

Change the account without editing code (environment variables):
    SENTINEL_USERNAME=...   SENTINEL_PASSWORD_HASH=...
Create a hash for a new password:
    .venv\\Scripts\\python.exe -m backend.auth "new password"

Prototype limits: one shared account, sessions kept in memory (a server
restart signs everyone out). Real per-user accounts are planned.
"""

import hashlib
import hmac
import os
import secrets
import sys
import threading
import time

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

ITERATIONS = 200_000
SESSION_SECONDS = 8 * 3600          # a session lasts one working shift
MAX_FAILURES = 5                    # brute-force protection
FAILURE_WINDOW = 5 * 60
LOCKOUT_SECONDS = 5 * 60

# Account. Default = the local demo account (only its hash is in the code).
# When hosted online, set SENTINEL_PASSWORD (a secret in the hosting
# service's settings): it is hashed at startup and replaces the demo password,
# so the public deployment never uses the demo password.
USERNAME = os.environ.get("SENTINEL_USERNAME", "kamp2026")
PASSWORD_HASH = os.environ.get(
    "SENTINEL_PASSWORD_HASH",
    "pbkdf2_sha256$200000$632fc30b69ccb517e1792ed2894345d7"
    "$a6ebb1c45b6a7afa9abed06292eaf544edbf1012d7f7514c60657216f7e2064b")
ROLES = ("SOC Admin", "Analyst")

_sessions = {}      # token -> {"username", "role", "expires"}
_failures = {}      # client address -> [timestamps of failed logins]
_locked_until = {}  # client address -> time when the lock ends
_lock = threading.Lock()
# "Bearer token" scheme; also adds the "Authorize" button to the /docs page.
_bearer = HTTPBearer(auto_error=False)


def hash_password(password, salt=None, iterations=ITERATIONS):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


if os.environ.get("SENTINEL_PASSWORD"):
    PASSWORD_HASH = hash_password(os.environ["SENTINEL_PASSWORD"])


def verify_password(password, stored_hash):
    try:
        _, iterations, salt_hex, digest_hex = stored_hash.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                     bytes.fromhex(salt_hex), int(iterations))
    except ValueError:
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)  # constant-time compare


def seconds_locked(client):
    """How many seconds this client must still wait (0 = not locked)."""
    with _lock:
        return max(0, int(_locked_until.get(client, 0) - time.time()))


def check_credentials(username, password, client):
    """True if correct. Records failures and applies the lockout."""
    # hmac.compare_digest also for the username, so timing reveals nothing.
    ok = hmac.compare_digest(username.encode(), USERNAME.encode()) & \
        verify_password(password, PASSWORD_HASH)
    with _lock:
        now = time.time()
        if ok:
            _failures.pop(client, None)
            return True
        recent = [t for t in _failures.get(client, []) if now - t < FAILURE_WINDOW]
        recent.append(now)
        _failures[client] = recent
        if len(recent) >= MAX_FAILURES:
            _locked_until[client] = now + LOCKOUT_SECONDS
            _failures.pop(client, None)
    return False


def create_session(username, role):
    token = secrets.token_urlsafe(32)
    with _lock:
        _sessions[token] = {"username": username, "role": role,
                            "expires": time.time() + SESSION_SECONDS}
    return token


def end_session(token):
    with _lock:
        _sessions.pop(token, None)


def require_user(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)):
    """FastAPI dependency: refuse the request unless a valid session token is sent."""
    if credentials is None:
        raise HTTPException(401, "Not signed in", headers={"WWW-Authenticate": "Bearer"})
    token = credentials.credentials
    with _lock:
        session = _sessions.get(token)
        if session and session["expires"] < time.time():
            _sessions.pop(token, None)
            session = None
    if session is None:
        raise HTTPException(401, "Session expired, please sign in again",
                            headers={"WWW-Authenticate": "Bearer"})
    return {**session, "token": token}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print('Usage: python -m backend.auth "new password"')
        sys.exit(1)
    print(hash_password(sys.argv[1]))
