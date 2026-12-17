"""
Module 4 - Backend: authentication for the FastAPI server.

The hashing, sessions and lockout logic lives in backend/security.py (plain
Python, also used by the browser-only version). This file only connects it
to FastAPI: every protected endpoint depends on require_user.

Create a hash for a new password:
    .venv\\Scripts\\python.exe -m backend.auth "new password"
"""

import sys

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.security import hash_password
from backend.service import ApiError, user_from_token

# "Bearer token" scheme; also adds the "Authorize" button to the /docs page.
_bearer = HTTPBearer(auto_error=False)


def require_user(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)):
    """FastAPI dependency: refuse the request unless a valid session token is sent."""
    try:
        return user_from_token(credentials.credentials if credentials else None)
    except ApiError as err:
        raise HTTPException(err.status, err.detail, headers=err.headers) from None


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print('Usage: python -m backend.auth "new password"')
        sys.exit(1)
    print(hash_password(sys.argv[1]))
