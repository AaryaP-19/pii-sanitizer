"""The two residual-risk entry points must agree.

A residual-risk report can be produced two ways:

* inline, by ``POST /api/v1/sanitize/file`` with ``run_residual_risk=true``,
  which audits the output it has just masked;
* directly, by ``POST /api/v1/audit/residual-risk`` on an already-masked file.

Given the same masked table and the same parameters they must return the same
report. Testing each in isolation would not catch the two drifting apart —
which they had: the sanitize path computed ``meets_module_threshold`` without
the ``target_met`` term the audit path applied, so the same data could pass one
and fail the other.
"""

import os

import pytest

from tests.conftest import make_key

# Two fully homogeneous groups: k=5 each, but every row in a group shares one
# diagnosis, so k passes while l fails. Exercises both halves of the report.
MASKED_CSV = (
    "age,pincode,gender,diagnosis\n"
    "30,380001,M,HIV+\n"
    "30,380001,F,HIV+\n"
    "30,380001,M,HIV+\n"
    "30,380001,F,HIV+\n"
    "30,380001,M,HIV+\n"
    "40,380002,F,Flu\n"
    "40,380002,M,Flu\n"
    "40,380002,F,Flu\n"
    "40,380002,M,Flu\n"
    "40,380002,F,Flu\n"
)

#: Fields that legitimately differ between the two calls and are excluded from
#: the comparison: the filename differs because the sanitize path audits its
#: own "<name>_sanitized.csv" output.
NON_COMPARABLE = {"filename"}


@pytest.fixture
def auth_research():
    raw, _record = make_key(modules=("research", "general", "vendor"))
    return {"Authorization": f"Bearer {raw}"}


def _strip(report):
    return {k: v for k, v in report.items() if k not in NON_COMPARABLE}


def inline_report(client, auth, csv_text, **form):
    """Report produced by the Upload & Scan path."""
    data = {"purpose": "research", "mode": "redact", "run_residual_risk": "true"}
    data.update({k: str(v) for k, v in form.items() if v is not None})

    response = client.post(
        "/api/v1/sanitize/file",
        headers=auth,
        files={"file": ("sample.csv", csv_text.encode(), "text/csv")},
        data=data,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return body["residual_risk"], body


def direct_report(client, auth, csv_text, **form):
    """Report produced by the dedicated Residual Risk audit."""
    data = {"purpose": "research"}
    data.update({k: str(v) for k, v in form.items() if v is not None})

    response = client.post(
        "/api/v1/audit/residual-risk",
        headers=auth,
        files={"file": ("sample.csv", csv_text.encode(), "text/csv")},
        data=data,
    )
    assert response.status_code == 200, response.text
    return response.json()["report"]


def sanitized_output(client, auth, csv_text, **form):
    """Run the sanitize path and read back the masked file it wrote.

    The inline check audits the *sanitized* output, so an honest comparison
    feeds that same output to the direct endpoint rather than the original.
    """
    _report, body = inline_report(client, auth, csv_text, **form)
    path = body["download_path"]
    assert path and os.path.exists(path), "sanitize should have written its output"
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


# ── k-anonymity only ──────────────────────────────────────────────────────────


def test_both_entry_points_agree_without_a_sensitive_column(client, auth_research):
    masked = sanitized_output(client, auth_research, MASKED_CSV)

    inline, _ = inline_report(client, auth_research, MASKED_CSV)
    direct = direct_report(client, auth_research, masked)

    assert _strip(inline) == _strip(direct)


def test_both_entry_points_report_no_diversity_block_when_unset(client, auth_research):
    inline, _ = inline_report(client, auth_research, MASKED_CSV)
    masked = sanitized_output(client, auth_research, MASKED_CSV)
    direct = direct_report(client, auth_research, masked)

    assert inline["diversity"] is None
    assert direct["diversity"] is None
    assert inline["privacy_level"] == direct["privacy_level"] == "k-anonymous"


# ── With l-diversity ──────────────────────────────────────────────────────────


def test_both_entry_points_agree_with_a_sensitive_column(client, auth_research):
    masked = sanitized_output(
        client, auth_research, MASKED_CSV, sensitive_column="diagnosis", l_target=2
    )

    inline, _ = inline_report(
        client, auth_research, MASKED_CSV, sensitive_column="diagnosis", l_target=2
    )
    direct = direct_report(
        client, auth_research, masked, sensitive_column="diagnosis", l_target=2
    )

    assert _strip(inline) == _strip(direct)


def test_the_diversity_block_matches_field_for_field(client, auth_research):
    masked = sanitized_output(
        client, auth_research, MASKED_CSV, sensitive_column="diagnosis", l_target=2
    )
    inline, _ = inline_report(
        client, auth_research, MASKED_CSV, sensitive_column="diagnosis", l_target=2
    )
    direct = direct_report(
        client, auth_research, masked, sensitive_column="diagnosis", l_target=2
    )

    assert inline["diversity"] is not None
    assert inline["diversity"] == direct["diversity"]
    assert inline["privacy_level"] == direct["privacy_level"]


@pytest.mark.parametrize("l_target", [2, 3])
@pytest.mark.parametrize("purpose", ["research", "general"])
def test_agreement_holds_across_targets_and_purposes(
    client, purpose, l_target
):
    raw, _ = make_key(modules=("research", "general"), label=f"{purpose}{l_target}")
    auth = {"Authorization": f"Bearer {raw}"}

    masked = sanitized_output(
        client, auth, MASKED_CSV,
        purpose=purpose, sensitive_column="diagnosis", l_target=l_target,
    )
    inline, _ = inline_report(
        client, auth, MASKED_CSV,
        purpose=purpose, sensitive_column="diagnosis", l_target=l_target,
    )
    direct = direct_report(
        client, auth, masked,
        purpose=purpose, sensitive_column="diagnosis", l_target=l_target,
    )

    assert _strip(inline) == _strip(direct)


def test_module_threshold_is_computed_the_same_way(client, auth_research):
    """The field that had actually drifted between the two paths."""
    masked = sanitized_output(
        client, auth_research, MASKED_CSV, purpose="vendor", sensitive_column="diagnosis"
    )
    inline, _ = inline_report(
        client, auth_research, MASKED_CSV, purpose="vendor", sensitive_column="diagnosis"
    )
    direct = direct_report(
        client, auth_research, masked, purpose="vendor", sensitive_column="diagnosis"
    )

    # Vendor demands k>=20; ten rows cannot supply it, so both must refuse.
    assert inline["module_min_k"] == direct["module_min_k"] == 20
    assert inline["meets_module_threshold"] is False
    assert direct["meets_module_threshold"] is False
    assert inline["meets_module_threshold"] == direct["meets_module_threshold"]


# ── Behaviour of the new parameters on the sanitize path ─────────────────────


def test_naming_a_sensitive_column_changes_the_inline_verdict(client, auth_research):
    without, _ = inline_report(client, auth_research, MASKED_CSV)
    with_column, _ = inline_report(
        client, auth_research, MASKED_CSV, sensitive_column="diagnosis", l_target=2
    )

    assert without["privacy_level"] == "k-anonymous"
    assert with_column["privacy_level"] == "k-anonymous-and-l-diverse"
    assert with_column["diversity"]["before"]["l"] == 1
    assert with_column["diversity"]["after"]["l"] >= 2


def test_an_absent_sensitive_column_degrades_to_k_only_with_a_note(client, auth_research):
    """Masking already succeeded, so the request is not failed — but the
    missing diversity check is stated rather than passed over."""
    report, body = inline_report(
        client, auth_research, MASKED_CSV, sensitive_column="not_a_column"
    )

    assert body["status"] == "done", "sanitization must not be thrown away"
    assert report["diversity"] is None
    assert any("not present in the masked output" in note for note in report["notes"])


def test_an_empty_sensitive_column_is_treated_as_unset(client, auth_research):
    blank, _ = inline_report(client, auth_research, MASKED_CSV, sensitive_column="")
    unset, _ = inline_report(client, auth_research, MASKED_CSV)

    assert blank["diversity"] is None
    assert _strip(blank) == _strip(unset)


def test_a_non_tabular_file_still_returns_no_residual_report(client, auth_research):
    response = client.post(
        "/api/v1/sanitize/file",
        headers=auth_research,
        files={"file": ("notes.txt", b"PAN ABCDE1234F", "text/plain")},
        data={"purpose": "research", "run_residual_risk": "true",
              "sensitive_column": "diagnosis"},
    )

    assert response.status_code == 200
    assert response.json()["residual_risk"] is None


def test_sensitive_values_never_appear_in_either_report(client, auth_research):
    masked = sanitized_output(
        client, auth_research, MASKED_CSV, sensitive_column="diagnosis"
    )
    inline, _ = inline_report(
        client, auth_research, MASKED_CSV, sensitive_column="diagnosis"
    )
    direct = direct_report(client, auth_research, masked, sensitive_column="diagnosis")

    for report in (inline, direct):
        assert "HIV+" not in str(report)
        assert "Flu" not in str(report)
