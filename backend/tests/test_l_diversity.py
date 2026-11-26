"""l-diversity: the check, the widening loop extension, and the report.

Written the way test_k_anonymity_adversarial.py is: constructed cases with a
known answer, edge cases that should not crash or loop, and KNOWN_GAPS-style
assertions pinning the limitations that remain.
"""

import uuid

import pandas as pd
import pytest

from core.k_anonymity import audit_dataframe, compute_k
from core.k_anonymity.diversity import (
    DEFAULT_L_TARGET,
    SensitiveColumnMissing,
    compute_l,
    failing_groups,
    global_distinct_values,
    group_diversity,
    is_l_achievable,
    rows_failing_diversity,
)
from core.k_anonymity.generalization import (
    generalize_until_k,
    generalize_until_k_and_l,
)
from core.k_anonymity.quasi_identifiers import (
    detect_quasi_identifiers,
    likely_identifier_columns,
)

QI = ["age", "pincode"]
SENSITIVE = "diagnosis"


def frame(rows):
    return pd.DataFrame(rows)


def homogeneous_table():
    """k=5 in both groups, but each group shares one diagnosis."""
    return frame(
        [{"age": "30", "pincode": "380001", "diagnosis": "HIV+"} for _ in range(5)]
        + [{"age": "40", "pincode": "380002", "diagnosis": "Flu"} for _ in range(5)]
    )


def released_frame(df, generalized, suppressed):
    """The generalized quasi-identifiers plus the untouched sensitive column."""
    released = generalized.drop(index=suppressed, errors="ignore")
    return released.join(df[SENSITIVE])


# ── Measuring diversity ───────────────────────────────────────────────────────


def test_a_k_anonymous_table_can_still_be_fully_disclosing():
    """The case k-anonymity misses: k=5 passes while the diagnosis is known."""
    df = homogeneous_table()

    assert compute_k(df, QI) == 5, "the table is properly k-anonymous"
    assert compute_l(df, QI, SENSITIVE) == 1, "but every group has one value"

    groups = group_diversity(df, QI, SENSITIVE, l_target=2)
    assert len(groups) == 2
    assert all(g.is_homogeneous for g in groups)
    assert all(not g.compliant for g in groups)


def test_failing_groups_and_rows_are_identified():
    df = homogeneous_table()

    assert len(failing_groups(df, QI, SENSITIVE, 2)) == 2
    assert rows_failing_diversity(df, QI, SENSITIVE, 2) == list(range(10))


def test_a_diverse_table_passes():
    df = frame([{"age": "30", "pincode": "380001", "diagnosis": "AB"[i % 2]} for i in range(10)])

    assert compute_l(df, QI, SENSITIVE) == 2
    assert failing_groups(df, QI, SENSITIVE, 2) == []


def test_group_detail_carries_counts_not_values():
    df = homogeneous_table()
    for group in group_diversity(df, QI, SENSITIVE, 2):
        payload = group.to_dict()
        assert set(payload) == {
            "group_index", "size", "distinct_sensitive", "compliant",
            "homogeneous", "rows",
        }
        assert "HIV+" not in str(payload)


def test_compute_l_mirrors_compute_k_on_degenerate_input():
    empty = pd.DataFrame(columns=["age", "pincode", "diagnosis"])
    assert compute_l(empty, QI, SENSITIVE) == 0

    df = homogeneous_table()
    # No quasi-identifiers means one bucket holding everything.
    assert compute_l(df, [], SENSITIVE) == global_distinct_values(df, SENSITIVE)


# ── The widening loop ─────────────────────────────────────────────────────────


def test_generalization_alone_can_restore_diversity():
    """Adjacent ages with different diagnoses merge into one diverse group."""
    df = frame(
        [{"age": "30", "pincode": "380001", "diagnosis": "HIV+"} for _ in range(5)]
        + [{"age": "31", "pincode": "380001", "diagnosis": "Flu"} for _ in range(5)]
        + [{"age": "32", "pincode": "380001", "diagnosis": "Asthma"} for _ in range(5)]
    )
    assert compute_l(df, QI, SENSITIVE) == 1

    generalized, steps, suppressed = generalize_until_k_and_l(df, QI, 5, SENSITIVE, 2)

    assert steps, "generalization should have been applied"
    assert suppressed == [], "no row needed withholding"
    assert compute_l(released_frame(df, generalized, suppressed), QI, SENSITIVE) >= 2


def test_two_homogeneous_groups_merge_into_one_diverse_group():
    df = homogeneous_table()
    generalized, steps, suppressed = generalize_until_k_and_l(df, QI, 5, SENSITIVE, 2)

    assert steps
    assert compute_l(released_frame(df, generalized, suppressed), QI, SENSITIVE) >= 2


def test_suppression_rescues_what_widening_cannot():
    """A small pocket sharing a unique value is withheld, as k outliers are."""
    df = frame(
        [
            {"age": str(30 + i % 2), "pincode": "380001", "diagnosis": ["HIV+", "Flu"][i % 2]}
            for i in range(20)
        ]
        + [{"age": "99", "pincode": "999999", "diagnosis": "RareX"} for _ in range(3)]
    )

    generalized, _steps, suppressed = generalize_until_k_and_l(df, QI, 5, SENSITIVE, 2)

    assert suppressed, "the outlier pocket should be withheld"
    assert compute_l(released_frame(df, generalized, suppressed), QI, SENSITIVE) >= 2


def test_the_k_only_path_is_untouched_by_the_l_extension():
    """generalize_until_k must behave exactly as it did before."""
    df = frame(
        [{"age": str(30 + (i % 3)), "pincode": "380001", "diagnosis": "X"} for i in range(12)]
        + [{"age": "71", "pincode": "560099", "diagnosis": "Y"}]
    )
    generalized, steps, suppressed = generalize_until_k(df, QI, 5)

    assert compute_k(generalized.drop(index=suppressed, errors="ignore"), QI) >= 5
    assert steps


def test_unachievable_l_does_not_loop_or_claim_success():
    """One value in the whole column: no regrouping can create diversity."""
    df = frame([{"age": str(30 + i), "pincode": "380001", "diagnosis": "Flu"} for i in range(20)])

    assert is_l_achievable(df, SENSITIVE, 2) is False
    generalized, _steps, suppressed = generalize_until_k_and_l(df, QI, 5, SENSITIVE, 2)

    assert compute_l(released_frame(df, generalized, suppressed), QI, SENSITIVE) == 1


# ── The report ────────────────────────────────────────────────────────────────


def test_report_distinguishes_k_anonymous_from_k_anonymous_and_l_diverse():
    df = homogeneous_table()

    k_only = audit_dataframe(df, quasi_identifiers=QI, k_target=5)
    assert k_only.privacy_level == "k-anonymous"
    assert k_only.to_dict()["diversity"] is None

    with_l = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )
    assert with_l.privacy_level == "k-anonymous-and-l-diverse"
    assert with_l.l_diverse is True


def test_report_flags_a_table_that_is_k_anonymous_only():
    df = frame([{"age": str(30 + i), "pincode": "380001", "diagnosis": "Flu"} for i in range(20)])
    report = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )

    assert report.privacy_level == "k-anonymous-only"
    assert report.l_diverse is False
    assert report.l_achievable is False


def test_report_records_before_and_after_diversity():
    df = homogeneous_table()
    payload = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    ).to_dict()
    diversity = payload["diversity"]

    assert diversity["sensitive_column"] == SENSITIVE
    assert diversity["l_target"] == 2
    assert diversity["before"]["l"] == 1
    assert diversity["before"]["groups_failing"] == 2
    assert diversity["before"]["groups_homogeneous"] == 2
    assert diversity["after"]["l"] >= 2
    assert diversity["after"]["groups_failing"] == 0
    assert diversity["achievable"] is True


def test_report_does_not_short_circuit_when_k_passes_but_l_fails():
    """k=5 is already met here; the audit must still fix diversity."""
    df = homogeneous_table()
    report = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )

    assert report.original_k >= 5, "k was satisfied from the start"
    assert report.generalization_steps, "yet generalization had to run for l"
    assert report.final_l >= 2


def test_report_never_leaks_sensitive_values():
    df = homogeneous_table()
    payload = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    ).to_dict()

    assert "HIV+" not in str(payload)
    assert "Flu" not in str(payload)


# ── Edge cases ────────────────────────────────────────────────────────────────


def test_missing_sensitive_column_is_a_clear_error():
    df = homogeneous_table()
    with pytest.raises(SensitiveColumnMissing, match="not found"):
        audit_dataframe(df, quasi_identifiers=QI, k_target=5, sensitive_column="nope")


def test_sensitive_column_cannot_also_be_a_quasi_identifier():
    df = homogeneous_table()
    with pytest.raises(ValueError, match="both a quasi-identifier"):
        audit_dataframe(
            df, quasi_identifiers=["age", SENSITIVE], k_target=5, sensitive_column=SENSITIVE
        )


def test_single_global_value_is_reported_as_unachievable_by_design():
    df = frame([{"age": str(30 + i), "pincode": "380001", "diagnosis": "Flu"} for i in range(20)])
    report = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )

    assert report.l_achievable is False
    assert any("unachievable" in note for note in report.notes)
    assert report.l_diverse is False, "must not silently pass"


def test_l_target_of_one_is_trivially_satisfied():
    df = homogeneous_table()
    report = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=1
    )
    assert report.final_l >= 1


def test_l_target_must_be_positive():
    df = homogeneous_table()
    with pytest.raises(ValueError, match="l_target"):
        audit_dataframe(
            df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=0
        )


def test_empty_table_with_a_sensitive_column_does_not_crash():
    empty = pd.DataFrame(columns=["age", "pincode", "diagnosis"])
    report = audit_dataframe(
        empty, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )
    assert report.row_count == 0


def test_single_row_with_a_sensitive_column_does_not_crash():
    df = frame([{"age": "30", "pincode": "380001", "diagnosis": "Flu"}])
    report = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )
    assert report.row_count == 1
    assert report.l_diverse is False


def test_sensitive_column_with_missing_values_is_handled():
    df = frame(
        [{"age": "30", "pincode": "380001", "diagnosis": None} for _ in range(5)]
        + [{"age": "30", "pincode": "380001", "diagnosis": "Flu"} for _ in range(5)]
    )
    assert compute_l(df, QI, SENSITIVE) == 2, "missing counts as its own value"


# ── Known gaps ────────────────────────────────────────────────────────────────


def test_gap_distinct_l_diversity_ignores_skew():
    """2-diverse but 99% one value — distinct l-diversity still passes.

    This is the documented weakness of the *distinct* variant; entropy and
    recursive (c,l)-diversity address it and are not implemented.
    """
    rows = [{"age": "30", "pincode": "380001", "diagnosis": "HIV+"} for _ in range(99)]
    rows.append({"age": "30", "pincode": "380001", "diagnosis": "Flu"})
    df = frame(rows)

    assert compute_l(df, QI, SENSITIVE) == 2
    report = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )
    assert report.l_diverse is True, (
        "if this now fails, a skew-aware variant was added — update the docs"
    )


def test_gap_only_one_sensitive_column_at_a_time():
    """Multiple sensitive attributes are not jointly analysed."""
    df = frame(
        [
            {"age": "30", "pincode": "380001", "diagnosis": "AB"[i % 2], "salary_band": "high"}
            for i in range(10)
        ]
    )
    report = audit_dataframe(
        df, quasi_identifiers=QI, k_target=5, sensitive_column=SENSITIVE, l_target=2
    )
    assert report.l_diverse is True
    # salary_band is homogeneous and goes unmeasured.
    assert compute_l(df, QI, "salary_band") == 1


# ── Part 2: identifier-vs-quasi-identifier advisory ──────────────────────────


def test_uuid_and_named_id_columns_are_flagged():
    df = pd.DataFrame(
        {
            "patient_ref": [f"REC-{i:04d}" for i in range(50)],
            "session_uuid": [str(uuid.uuid4()) for _ in range(50)],
            "age": [str(20 + i) for i in range(50)],
        }
    )
    flagged = {entry["column"] for entry in likely_identifier_columns(df)}

    assert flagged == {"patient_ref", "session_uuid"}


def test_the_advisory_never_removes_a_column_from_the_audit():
    """The guard against reintroducing the dropped-quasi-identifier bug."""
    df = pd.DataFrame(
        {
            "patient_ref": [f"REC-{i:04d}" for i in range(50)],
            "age": [str(20 + i) for i in range(50)],
            "pincode": [str(500000 + i) for i in range(50)],
            "gender": ["MF"[i % 2] for i in range(50)],
        }
    )
    detected = detect_quasi_identifiers(df)

    assert "age" in detected
    assert "pincode" in detected

    report = audit_dataframe(df, k_target=5)
    assert report.original_k == 1, "the table is fully re-identifiable and must say so"


@pytest.mark.parametrize(
    "values",
    [
        [str(20 + i) for i in range(50)],      # age
        [str(1950 + i) for i in range(50)],    # year of birth
        [str(150 + i) for i in range(50)],     # height in cm
    ],
)
def test_sequential_demographics_are_not_flagged_as_identifiers(values):
    """Sequential integers are deliberately not a signal.

    Age, year of birth and height are all perfectly sequential once sorted. A
    sequential-run rule would classify them as record keys and drop the most
    identifying columns in the table.
    """
    df = pd.DataFrame({"age": values})
    assert likely_identifier_columns(df) == []


def test_a_non_unique_column_is_never_flagged():
    df = pd.DataFrame({"record_id": ["a", "a", "b", "b"]})
    assert likely_identifier_columns(df) == []


def test_the_advisory_appears_in_the_report_notes():
    df = pd.DataFrame(
        {
            "patient_ref": [f"REC-{i:04d}" for i in range(50)],
            "age": [str(20 + i) for i in range(50)],
            "gender": ["MF"[i % 2] for i in range(50)],
        }
    )
    report = audit_dataframe(df, k_target=5)

    assert any("look like record identifiers" in note for note in report.notes)
