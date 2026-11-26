"""API key issuing, hashing and lookup.

Keys look like ``pii_sk_test_<secret>`` / ``pii_sk_live_<secret>``. Only the
SHA-256 hash is ever stored — the raw key is returned once, at creation, and
cannot be recovered afterwards.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from core.masking.purposes import VALID_PURPOSES, min_k_for_purpose

from . import store

TEST_PREFIX = "pii_sk_test_"
LIVE_PREFIX = "pii_sk_live_"
SECRET_BYTES = 24  # -> 32 url-safe characters

#: requests allowed per rolling minute, by tier
RATE_LIMIT_TIERS: Dict[str, int] = {
    "free": 10,
    "standard": 60,
    "pro": 300,
    "internal": 1000,
}
DEFAULT_TIER = "standard"


class KeyError_(ValueError):
    """Invalid key configuration."""


@dataclass
class ApiKeyRecord:
    """A stored key, as the API sees it. Never holds the raw secret."""

    key_id: str
    key_prefix: str
    environment: str
    org_id: str
    label: str
    allowed_modules: List[str]
    rate_limit_tier: str
    status: str
    created_at: str
    revoked_at: Optional[str] = None
    last_used_at: Optional[str] = None

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    @property
    def rate_limit_per_minute(self) -> int:
        return RATE_LIMIT_TIERS.get(self.rate_limit_tier, RATE_LIMIT_TIERS[DEFAULT_TIER])

    def allows(self, purpose: str) -> bool:
        return purpose in self.allowed_modules

    def min_k_target(self, purpose: str) -> int:
        """The k floor this key must meet for a given purpose module."""
        return min_k_for_purpose(purpose)

    def to_dict(self) -> Dict:
        return {
            "key_id": self.key_id,
            "key_prefix": self.key_prefix,
            "environment": self.environment,
            "org_id": self.org_id,
            "label": self.label,
            "allowed_modules": list(self.allowed_modules),
            "rate_limit_tier": self.rate_limit_tier,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "status": self.status,
            "created_at": self.created_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
        }


def hash_key(raw_key: str) -> str:
    """SHA-256 of the raw key. This is the only form that gets persisted."""
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def generate_raw_key(environment: str = "test") -> str:
    """Mint a new raw key string."""
    if environment not in ("test", "live"):
        raise KeyError_("environment must be 'test' or 'live'")
    prefix = TEST_PREFIX if environment == "test" else LIVE_PREFIX
    return prefix + secrets.token_urlsafe(SECRET_BYTES)


def environment_of(raw_key: str) -> Optional[str]:
    if raw_key.startswith(TEST_PREFIX):
        return "test"
    if raw_key.startswith(LIVE_PREFIX):
        return "live"
    return None


def display_prefix(raw_key: str) -> str:
    """A safe, non-reversible fragment for showing which key is which."""
    env_prefix = TEST_PREFIX if raw_key.startswith(TEST_PREFIX) else LIVE_PREFIX
    secret = raw_key[len(env_prefix):]
    return f"{env_prefix}{secret[:4]}...{secret[-2:]}" if len(secret) > 8 else env_prefix


def _record_from_row(row: Dict) -> ApiKeyRecord:
    return ApiKeyRecord(
        key_id=row["key_id"],
        key_prefix=row["key_prefix"],
        environment=row["environment"],
        org_id=row["org_id"],
        label=row.get("label") or "",
        allowed_modules=[m for m in (row["allowed_modules"] or "").split(",") if m],
        rate_limit_tier=row["rate_limit_tier"],
        status=row["status"],
        created_at=row["created_at"],
        revoked_at=row.get("revoked_at"),
        last_used_at=row.get("last_used_at"),
    )


def create_key(
    org_id: str,
    allowed_modules: Sequence[str],
    rate_limit_tier: str = DEFAULT_TIER,
    environment: str = "test",
    label: str = "",
    raw_key: Optional[str] = None,
) -> tuple:
    """Issue a new key. Returns ``(raw_key, ApiKeyRecord)``.

    ``raw_key`` is the only time the secret exists outside the caller — the
    store keeps just its hash.
    """
    modules = [m.strip() for m in allowed_modules if m and m.strip()]
    unknown = [m for m in modules if m not in VALID_PURPOSES]
    if unknown:
        raise KeyError_(
            f"Unknown purpose module(s): {', '.join(unknown)}. "
            f"Valid modules: {', '.join(VALID_PURPOSES)}"
        )
    if not modules:
        raise KeyError_("A key must allow at least one purpose module.")
    if rate_limit_tier not in RATE_LIMIT_TIERS:
        raise KeyError_(
            f"Unknown rate limit tier '{rate_limit_tier}'. "
            f"Valid tiers: {', '.join(RATE_LIMIT_TIERS)}"
        )

    raw = raw_key or generate_raw_key(environment)
    env = environment_of(raw)
    if env is None:
        raise KeyError_(
            f"A key must start with '{TEST_PREFIX}' or '{LIVE_PREFIX}'."
        )

    record = {
        "key_id": "key_" + secrets.token_hex(8),
        "key_hash": hash_key(raw),
        "key_prefix": display_prefix(raw),
        "environment": env,
        "org_id": org_id,
        "label": label,
        "allowed_modules": ",".join(modules),
        "rate_limit_tier": rate_limit_tier,
        "status": "active",
        "created_at": store.utc_now(),
    }
    store.insert_key(record)
    return raw, _record_from_row(record)


def lookup(raw_key: str) -> Optional[ApiKeyRecord]:
    """Find a key by its hash. Returns None when there is no such key."""
    if not raw_key or environment_of(raw_key) is None:
        return None
    row = store.get_key_by_hash(hash_key(raw_key))
    return _record_from_row(row) if row else None


def verify_raw_key(raw_key: str, stored_hash: str) -> bool:
    """Constant-time comparison of a presented key against a stored hash."""
    return hmac.compare_digest(hash_key(raw_key), stored_hash)


def rotate_key(key_id: str, label: Optional[str] = None) -> tuple:
    """Revoke a key and issue a replacement carrying the same scopes.

    Returns ``(new_raw_key, new_record, old_record)``.
    """
    row = store.get_key_by_id(key_id)
    if not row:
        raise KeyError_(f"No such key: {key_id}")
    old = _record_from_row(row)

    new_raw, new_record = create_key(
        org_id=old.org_id,
        allowed_modules=old.allowed_modules,
        rate_limit_tier=old.rate_limit_tier,
        environment=old.environment,
        label=label if label is not None else old.label,
    )
    store.revoke_key(key_id, rotated_to=new_record.key_id)
    old.status = "revoked"
    return new_raw, new_record, old


def list_keys(org_id: Optional[str] = None) -> List[ApiKeyRecord]:
    return [_record_from_row(row) for row in store.list_keys(org_id)]
