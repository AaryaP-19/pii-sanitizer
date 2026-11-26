"""API-key authentication, module scoping and rate limiting."""

import pytest

from api import keys as keystore
from api import store
from api.ratelimit import limiter
from tests.conftest import make_key


# ── Successful call ───────────────────────────────────────────────────────────


def test_sanitize_text_succeeds_with_a_valid_key(client, auth):
    response = client.post(
        "/api/v1/sanitize/text",
        headers=auth,
        json={
            "text": "Contact Priya at priya.patel@example.com or PAN ABCDE1234F",
            "purpose": "general",
            "mode": "redact",
        },
    )

    assert response.status_code == 200, response.text
    body = response.json()

    assert body["status"] == "done"
    assert body["pii_count"] >= 2
    assert "EMAIL" in body["entity_counts"]
    assert "PAN" in body["entity_counts"]
    assert "priya.patel@example.com" not in body["sanitized_text"]
    assert "ABCDE1234F" not in body["sanitized_text"]
    assert body["risk"]["level"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert body["job_id"].startswith("job_")


def test_sanitize_result_is_retrievable_as_a_job(client, auth):
    response = client.post(
        "/api/v1/sanitize/text",
        headers=auth,
        json={"text": "Call 9876543210", "purpose": "general", "mode": "mask"},
    )
    job_id = response.json()["job_id"]

    job = client.get(f"/api/v1/jobs/{job_id}", headers=auth)
    assert job.status_code == 200
    body = job.json()
    assert body["status"] == "succeeded"
    assert body["job_type"] == "sanitize_text"
    # The job record keeps counts, never the text itself.
    assert "sanitized_text" not in body["result"]


# ── Invalid keys ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "header",
    [
        None,
        {"Authorization": "Bearer pii_sk_test_not_a_real_key"},
        {"Authorization": "Bearer totally-malformed"},
        {"Authorization": "Bearer "},
    ],
)
def test_invalid_key_is_rejected_with_401(client, header):
    response = client.post(
        "/api/v1/sanitize/text",
        headers=header or {},
        json={"text": "hello", "purpose": "general", "mode": "redact"},
    )
    assert response.status_code == 401


def test_revoked_key_is_rejected_with_401(client):
    raw, record = make_key()
    store.revoke_key(record.key_id)

    response = client.post(
        "/api/v1/sanitize/text",
        headers={"Authorization": f"Bearer {raw}"},
        json={"text": "hello", "purpose": "general", "mode": "redact"},
    )
    assert response.status_code == 401
    assert "revoked" in response.json()["detail"].lower()


def test_only_the_key_hash_is_stored(client):
    raw, record = make_key()
    row = store.get_key_by_id(record.key_id)

    assert raw not in str(row)
    assert row["key_hash"] == keystore.hash_key(raw)
    assert len(row["key_hash"]) == 64
    assert row["key_prefix"].startswith("pii_sk_test_")


def test_generated_keys_use_the_documented_format():
    test_key = keystore.generate_raw_key("test")
    live_key = keystore.generate_raw_key("live")

    assert test_key.startswith("pii_sk_test_")
    assert live_key.startswith("pii_sk_live_")
    assert keystore.generate_raw_key("test") != test_key


# ── Module scoping ────────────────────────────────────────────────────────────


def test_disallowed_purpose_module_is_rejected_with_403(client):
    raw, _record = make_key(modules=("general",))

    response = client.post(
        "/api/v1/sanitize/text",
        headers={"Authorization": f"Bearer {raw}"},
        json={"text": "Rahul, 9876543210", "purpose": "vendor", "mode": "redact"},
    )

    assert response.status_code == 403
    assert "vendor" in response.json()["detail"]


def test_disallowed_module_is_rejected_on_file_uploads_too(client):
    raw, _record = make_key(modules=("general",))

    response = client.post(
        "/api/v1/sanitize/file",
        headers={"Authorization": f"Bearer {raw}"},
        files={"file": ("sample.csv", b"name,age\nRahul,31\n", "text/csv")},
        data={"purpose": "hr", "mode": "redact"},
    )

    assert response.status_code == 403


def test_unknown_purpose_module_is_a_400(client, auth):
    response = client.post(
        "/api/v1/sanitize/text",
        headers=auth,
        json={"text": "hello", "purpose": "marketing", "mode": "redact"},
    )
    assert response.status_code == 400


def test_modules_endpoint_reports_scope_and_k_targets(client, auth):
    response = client.get("/api/v1/modules", headers=auth)
    assert response.status_code == 200
    body = response.json()

    by_id = {m["id"]: m for m in body["modules"]}
    assert set(by_id) == {"general", "medical", "hr", "legal", "vendor", "research"}
    assert by_id["vendor"]["min_k_target"] == 20
    assert by_id["research"]["min_k_target"] == 5
    assert by_id["general"]["allowed_for_key"] is True
    assert by_id["vendor"]["allowed_for_key"] is False


# ── Rate limiting ─────────────────────────────────────────────────────────────


def test_exceeding_the_tier_budget_is_rejected_with_429(client):
    raw, _record = make_key(tier="free")  # 10 requests/minute
    headers = {"Authorization": f"Bearer {raw}"}
    limit = keystore.RATE_LIMIT_TIERS["free"]

    for i in range(limit):
        ok = client.get("/api/v1/modules", headers=headers)
        assert ok.status_code == 200, f"request {i + 1} should be inside the budget"

    blocked = client.get("/api/v1/modules", headers=headers)
    assert blocked.status_code == 429
    assert blocked.headers["Retry-After"]
    assert "rate limit" in blocked.json()["detail"].lower()


def test_rate_limits_are_tracked_per_key(client):
    raw_a, _ = make_key(tier="free", label="a")
    raw_b, _ = make_key(tier="free", label="b")

    for _ in range(keystore.RATE_LIMIT_TIERS["free"]):
        client.get("/api/v1/modules", headers={"Authorization": f"Bearer {raw_a}"})

    assert client.get(
        "/api/v1/modules", headers={"Authorization": f"Bearer {raw_a}"}
    ).status_code == 429
    assert client.get(
        "/api/v1/modules", headers={"Authorization": f"Bearer {raw_b}"}
    ).status_code == 200


# ── Key rotation ──────────────────────────────────────────────────────────────


def test_rotating_a_key_revokes_the_old_one_and_issues_a_new_one(client):
    raw, record = make_key()
    headers = {"Authorization": f"Bearer {raw}"}

    response = client.post("/api/v1/keys/rotate", headers=headers, json={})
    assert response.status_code == 200
    body = response.json()

    new_raw = body["api_key"]
    assert new_raw.startswith("pii_sk_test_")
    assert new_raw != raw
    assert body["new_key"]["allowed_modules"] == record.allowed_modules
    assert body["revoked_key"]["key_id"] == record.key_id

    limiter.reset()
    assert client.get("/api/v1/modules", headers=headers).status_code == 401
    assert client.get(
        "/api/v1/modules", headers={"Authorization": f"Bearer {new_raw}"}
    ).status_code == 200


# ── Audit logging ─────────────────────────────────────────────────────────────


def test_audit_log_records_the_call_without_any_pii(client, auth):
    secret_email = "priya.patel@example.com"
    client.post(
        "/api/v1/sanitize/text",
        headers=auth,
        json={"text": f"Reach me at {secret_email}", "purpose": "general", "mode": "redact"},
    )

    response = client.get("/api/v1/audit-log", headers=auth)
    assert response.status_code == 200
    events = response.json()["events"]
    assert events

    event = events[0]
    assert event["action"] == "SANITIZE_TEXT"
    assert event["purpose_module"] == "general"
    assert event["org_id"] == "org_test"
    assert event["key_id"]
    assert event["timestamp"]
    assert "EMAIL" in event["entity_types"]
    assert event["entity_counts"]["EMAIL"] >= 1
    assert event["risk_score"] is not None

    # The value itself must appear nowhere in the audit trail.
    assert secret_email not in str(response.json())


def test_audit_log_is_scoped_to_the_calling_organisation(client, auth):
    client.post(
        "/api/v1/sanitize/text",
        headers=auth,
        json={"text": "9876543210", "purpose": "general", "mode": "redact"},
    )

    other_raw, _ = make_key(org_id="org_other", label="other")
    response = client.get(
        "/api/v1/audit-log", headers={"Authorization": f"Bearer {other_raw}"}
    )
    assert response.json()["events"] == []


def test_jobs_are_scoped_to_the_calling_organisation(client, auth):
    job_id = client.post(
        "/api/v1/sanitize/text",
        headers=auth,
        json={"text": "9876543210", "purpose": "general", "mode": "redact"},
    ).json()["job_id"]

    other_raw, _ = make_key(org_id="org_other", label="other")
    response = client.get(
        f"/api/v1/jobs/{job_id}", headers={"Authorization": f"Bearer {other_raw}"}
    )
    assert response.status_code == 404
