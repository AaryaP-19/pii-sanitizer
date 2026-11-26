"""The /api/v1/audit/residual-risk endpoint and its module-threshold check."""

import io

import pandas as pd

from tests.conftest import make_key


def k1_rows():
    """13 masked rows whose quasi-identifiers give k=1 (one lone outlier)."""
    rows = [
        {
            "name": "[REDACTED]",
            "age": str(30 + (i % 3)),
            "pincode": "380001",
            "gender": "M" if i % 2 else "F",
        }
        for i in range(12)
    ]
    rows.append(
        {"name": "[REDACTED]", "age": "71", "pincode": "560099", "gender": "M"}
    )
    return rows


def csv_upload(rows):
    buffer = io.BytesIO()
    pd.DataFrame(rows).to_csv(buffer, index=False)
    buffer.seek(0)
    return {"file": ("masked.csv", buffer.read(), "text/csv")}


# ── Inline rows ───────────────────────────────────────────────────────────────


def test_residual_risk_reports_before_and_after_k(client, auth):
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        json={"purpose": "research", "rows": k1_rows(), "k_target": 5},
    )

    assert response.status_code == 200, response.text
    body = response.json()
    report = body["report"]

    assert report["before"]["k"] == 1
    assert report["after"]["k"] >= 5
    assert report["before"]["rows_below_target"] == 13
    assert report["after"]["rows_below_target"] == 0
    assert report["columns_generalized"]
    assert report["values_changed"] > 0
    assert body["k_target"] == 5
    assert body["job_id"].startswith("job_")


def test_residual_risk_defaults_the_target_to_the_module_minimum(client, auth):
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        json={"purpose": "research", "rows": k1_rows()},
    )

    body = response.json()
    assert body["module_min_k"] == 5   # Research accepts k>=5
    assert body["k_target"] == 5


def test_vendor_threshold_is_stricter_than_research(client):
    raw, _record = make_key(modules=("vendor", "research"))
    headers = {"Authorization": f"Bearer {raw}"}
    rows = k1_rows()

    research = client.post(
        "/api/v1/audit/residual-risk",
        headers=headers,
        json={"purpose": "research", "rows": rows},
    ).json()
    vendor = client.post(
        "/api/v1/audit/residual-risk",
        headers=headers,
        json={"purpose": "vendor", "rows": rows},
    ).json()

    assert research["module_min_k"] == 5
    assert vendor["module_min_k"] == 20

    # 13 rows cannot support k>=20, so the vendor release must not pass.
    assert research["meets_module_threshold"] is True
    assert vendor["meets_module_threshold"] is False


def test_result_is_checked_against_the_module_threshold_not_just_the_target(client):
    raw, _record = make_key(modules=("vendor",))
    headers = {"Authorization": f"Bearer {raw}"}

    # A target below the module minimum is still judged against the minimum.
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=headers,
        json={"purpose": "vendor", "rows": k1_rows(), "k_target": 5},
    )
    body = response.json()

    assert body["k_target"] == 5
    assert body["report"]["after"]["k"] >= 5
    assert body["module_min_k"] == 20
    assert body["meets_module_threshold"] is False


def test_explicit_quasi_identifiers_are_honoured(client, auth):
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        json={
            "purpose": "research",
            "rows": k1_rows(),
            "quasi_identifiers": ["age", "gender"],
            "k_target": 5,
        },
    )

    report = response.json()["report"]
    assert report["quasi_identifiers"] == ["age", "gender"]
    assert report["quasi_identifier_source"] == "explicit"


def test_unknown_quasi_identifier_column_is_a_400(client, auth):
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        json={
            "purpose": "research",
            "rows": k1_rows(),
            "quasi_identifiers": ["shoe_size"],
        },
    )
    assert response.status_code == 400


# ── File upload ───────────────────────────────────────────────────────────────


def test_residual_risk_accepts_a_masked_csv_upload(client, auth):
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        files=csv_upload(k1_rows()),
        data={"purpose": "research", "k_target": "5"},
    )

    assert response.status_code == 200, response.text
    report = response.json()["report"]
    assert report["filename"] == "masked.csv"
    assert report["before"]["k"] == 1
    assert report["after"]["k"] >= 5


def test_non_tabular_upload_is_rejected(client, auth):
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        files={"file": ("notes.pdf", b"%PDF-1.4", "application/pdf")},
        data={"purpose": "research"},
    )
    assert response.status_code == 400


# ── Auth still applies ────────────────────────────────────────────────────────


def test_residual_risk_requires_a_valid_key(client):
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers={"Authorization": "Bearer pii_sk_test_bogus"},
        json={"purpose": "research", "rows": k1_rows()},
    )
    assert response.status_code == 401


def test_residual_risk_enforces_module_scope(client):
    raw, _record = make_key(modules=("general",))
    response = client.post(
        "/api/v1/audit/residual-risk",
        headers={"Authorization": f"Bearer {raw}"},
        json={"purpose": "vendor", "rows": k1_rows()},
    )
    assert response.status_code == 403


# ── Auditing ──────────────────────────────────────────────────────────────────


def test_residual_risk_call_is_audited_with_k_values_and_no_row_data(client, auth):
    client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        json={"purpose": "research", "rows": k1_rows(), "k_target": 5},
    )

    events = client.get("/api/v1/audit-log", headers=auth).json()["events"]
    event = next(e for e in events if e["action"] == "RESIDUAL_RISK")

    assert event["k_before"] == 1
    assert event["k_after"] >= 5
    assert event["k_target"] == 5
    assert event["rows_flagged"] == 13
    assert event["purpose_module"] == "research"

    # Neither the outlier's values nor any flagged row contents are logged.
    serialized = str(events)
    assert "560099" not in serialized
    assert "flagged_rows" not in serialized


def test_residual_risk_job_is_retrievable(client, auth):
    job_id = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        json={"purpose": "research", "rows": k1_rows(), "k_target": 5},
    ).json()["job_id"]

    job = client.get(f"/api/v1/jobs/{job_id}", headers=auth).json()

    assert job["job_type"] == "residual_risk"
    assert job["status"] == "succeeded"
    assert job["result"]["original_k"] == 1
    assert job["result"]["final_k"] >= 5
    assert "flagged_rows" not in job["result"]


# ── Sanitize + audit in one call ──────────────────────────────────────────────


def test_sanitize_file_can_return_the_residual_risk_report(client, auth):
    rows = k1_rows()
    response = client.post(
        "/api/v1/sanitize/file",
        headers=auth,
        files=csv_upload(rows),
        data={
            "purpose": "research",
            "mode": "redact",
            "run_residual_risk": "true",
            "k_target": "5",
        },
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["residual_risk"] is not None
    assert body["residual_risk"]["before"]["k"] >= 1
    assert body["residual_risk"]["module_min_k"] == 5
