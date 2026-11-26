"""Command-line management for API keys.

    python scripts/manage_keys.py create --org acme --modules general,research
    python scripts/manage_keys.py list
    python scripts/manage_keys.py revoke key_abc123
    python scripts/manage_keys.py rotate key_abc123

The raw key is printed once, at creation or rotation. It is not recoverable
afterwards — only its SHA-256 hash is stored.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api import keys as keystore  # noqa: E402
from api import store  # noqa: E402
from core.masking.purposes import VALID_PURPOSES  # noqa: E402


def cmd_create(args) -> int:
    modules = [m.strip() for m in args.modules.split(",") if m.strip()]
    try:
        raw, record = keystore.create_key(
            org_id=args.org,
            allowed_modules=modules,
            rate_limit_tier=args.tier,
            environment=args.env,
            label=args.label,
        )
    except keystore.KeyError_ as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"key_id:  {record.key_id}")
    print(f"org:     {record.org_id}")
    print(f"modules: {', '.join(record.allowed_modules)}")
    print(f"tier:    {record.rate_limit_tier} ({record.rate_limit_per_minute}/min)")
    print()
    print("Store this key now — it will not be shown again:")
    print(f"  {raw}")
    return 0


def cmd_list(args) -> int:
    records = keystore.list_keys(args.org)
    if not records:
        print("no keys")
        return 0

    print(f"{'KEY ID':<22} {'ORG':<24} {'ENV':<6} {'TIER':<10} {'STATUS':<9} MODULES")
    for record in records:
        print(
            f"{record.key_id:<22} {record.org_id:<24} {record.environment:<6} "
            f"{record.rate_limit_tier:<10} {record.status:<9} "
            f"{','.join(record.allowed_modules)}"
        )
    return 0


def cmd_revoke(args) -> int:
    if not store.get_key_by_id(args.key_id):
        print(f"error: no such key: {args.key_id}", file=sys.stderr)
        return 1
    store.revoke_key(args.key_id)
    print(f"revoked {args.key_id}")
    return 0


def cmd_rotate(args) -> int:
    try:
        raw, new_record, old_record = keystore.rotate_key(args.key_id, args.label)
    except keystore.KeyError_ as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"revoked: {old_record.key_id}")
    print(f"new:     {new_record.key_id}")
    print()
    print("Store this key now — it will not be shown again:")
    print(f"  {raw}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="issue a new API key")
    create.add_argument("--org", required=True, help="organisation id")
    create.add_argument(
        "--modules",
        default="general",
        help=f"comma-separated purpose modules ({', '.join(VALID_PURPOSES)})",
    )
    create.add_argument(
        "--tier",
        default=keystore.DEFAULT_TIER,
        choices=sorted(keystore.RATE_LIMIT_TIERS),
    )
    create.add_argument("--env", default="test", choices=["test", "live"])
    create.add_argument("--label", default="")
    create.set_defaults(func=cmd_create)

    listing = sub.add_parser("list", help="list keys")
    listing.add_argument("--org", default=None)
    listing.set_defaults(func=cmd_list)

    revoke = sub.add_parser("revoke", help="revoke a key")
    revoke.add_argument("key_id")
    revoke.set_defaults(func=cmd_revoke)

    rotate = sub.add_parser("rotate", help="revoke a key and issue its replacement")
    rotate.add_argument("key_id")
    rotate.add_argument("--label", default=None)
    rotate.set_defaults(func=cmd_rotate)

    args = parser.parse_args()
    store.init_db()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
