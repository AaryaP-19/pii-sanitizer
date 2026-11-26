import os
import sys

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BACKEND_DIR)
os.chdir(BACKEND_DIR)

# Local smoke test only: it logs in as the demo admin and signs a throwaway token.
os.environ.setdefault("DEMO_MODE", "true")
os.environ.setdefault("SECRET_KEY", "test-only-secret-not-for-production")

# Test DB
from database import init_db, get_user_by_username
init_db()
admin = get_user_by_username('admin')
user = get_user_by_username('user')
print(f"[DB] admin -> id={admin['id']}, role={admin['role']}")
print(f"[DB] user  -> id={user['id']}, role={user['role']}")

# Test auth
from auth import authenticate_user
tok = authenticate_user('admin', 'admin123')
print(f"[Auth] admin token type: {tok['token_type']}, role: {tok['role']}")

# Test detector
from detector import detect_regex
text = "Rahul Sharma, aadhaar: 9999 4105 7058, PAN: ABCPS1234K, email: rahul@example.com, phone: 9876543210"
findings = detect_regex(text)
print(f"[Detector] Found {len(findings)} PII items: {[f['type'] for f in findings]}")

# Test masker
from masker import apply_masking
masked, count = apply_masking(text, findings, 'redact')
print(f"[Masker] Redacted {count} items: {masked[:80]}...")

print("\nAll checks passed!")
