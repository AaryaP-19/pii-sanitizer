import os
import bcrypt
import jwt
from datetime import datetime, timedelta
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from database import get_user_by_username, get_user_by_id, log_audit

# Values copied verbatim from .env.example — treated the same as "unset".
_PLACEHOLDER_SECRETS = {"your_jwt_secret_here"}


def _load_secret_key() -> str:
    """Read the JWT signing key from the environment; refuse to start without one.

    There is deliberately no fallback: a default baked into the source would let
    anyone who has read the repository forge tokens for any deployment that
    forgot to set SECRET_KEY.
    """
    key = os.environ.get("SECRET_KEY", "").strip()
    if not key or key in _PLACEHOLDER_SECRETS:
        raise RuntimeError(
            "SECRET_KEY is not set. Add it to backend/.env (or the environment) "
            "before starting the server. Generate one with: "
            "python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
    return key


SECRET_KEY = _load_secret_key()
ALGORITHM = "HS256"
TOKEN_EXPIRE_HOURS = 24

security = HTTPBearer()


# ── Token helpers ─────────────────────────────────────────────────────────────

def create_access_token(user_id: int, username: str, role: str) -> str:
    """Create a signed JWT token."""
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=TOKEN_EXPIRE_HOURS),
        "iat": datetime.utcnow(),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    """Decode and validate a JWT token."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired. Please log in again.",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        )


# ── FastAPI Dependencies ──────────────────────────────────────────────────────

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    """Dependency: decode JWT and return current user dict."""
    payload = decode_token(credentials.credentials)
    user_id = int(payload["sub"])
    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found.",
        )
    return user


def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    """Dependency: require admin role."""
    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required.",
        )
    return current_user


# ── Login logic (called by main.py route) ────────────────────────────────────

def authenticate_user(username: str, password: str) -> dict:
    """
    Verify credentials and return a token dict on success.
    Raises HTTPException on failure.
    """
    user = get_user_by_username(username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    # Check password
    if not bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    token = create_access_token(user["id"], user["username"], user["role"])

    log_audit(
        user_id=user["id"],
        username=user["username"],
        action="LOGIN",
        details=f"User logged in successfully with role={user['role']}",
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "role": user["role"],
        "user_id": user["id"],
    }
