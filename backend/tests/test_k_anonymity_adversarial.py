"""Adversarial and edge-case evaluation of the k-anonymity module.

``test_k_anonymity.py`` covers the happy paths. This file covers the shapes
that break assumptions: degenerate tables, values that look alike but are not,
reports that disagree with reality, and the gaps k-anonymity does not close at
all.

The KNOWN_GAPS section asserts that limitations are *still* limitations, so the
honest assessment cannot silently go stale.
"""

import io
import os
import random

import pandas as pd
import pytest

from core.k_anonymity import (
    audit_dataframe,
    audit_file,
    compute_k,
    detect_quasi_identifiers,
    risky_rows,
)
from core.k_anonymity.generalization import generalize_until_k
from core.k_anonymity.quasi_identifiers import excluded_for_cardinality
from core.k_anonymity.tabular import UnsupportedTabularFormat, load_sql


# ── Degenerate tables ─────────────────────────────────────────────────────────


def test_single_row_table_does_not_crash_and_does_not_claim_safety():
    report = audit_dataframe(pd.DataFrame([{"age": "30", "gender": "M"}]), k_target=5)

    assert report.row_count == 1
    assert report.target_met is False


def test_table_of_identical_rows_is_maximally_anonymous():
    """Twenty identical rows are indistinguishable — that is k=20, not k=1."""
    df = pd.DataFrame([{"age": "30", "gender": "M"}] * 20)

    assert compute_k(df, ["age", "gender"]) == 20
    report = audit_dataframe(df, quasi_identifiers=["age", "gender"], k_target=5)
    assert report.original_k == 20
    assert report.target_met is True
    assert report.generalization_steps == []


def test_zero_row_table_is_handled():
    report = audit_dataframe(pd.DataFrame(columns=["age", "gender"]), k_target=5)

    assert report.row_count == 0
    assert report.target_met is False


def test_single_column_table():
    df = pd.DataFrame([{"gender": "M" if i % 2 else "F"} for i in range(20)])
    report = audit_dataframe(df, k_target=5)

    assert report.quasi_identifiers == ["gender"]
    assert report.original_k == 10


def test_table_with_only_direct_identifiers_fails_closed():
    df = pd.DataFrame([{"name": f"N{i}", "email": f"a{i}@b.com"} for i in range(10)])
    report = audit_dataframe(df, k_target=5)

    assert report.quasi_identifiers == []
    assert report.target_met is False
    assert any("auto-detected" in note for note in report.notes)


def test_constant_columns_are_not_quasi_identifiers():
    """A column with one value everywhere distinguishes nobody."""
    df = pd.DataFrame([{"country": "IN", "gender": "M" if i % 2 else "F"} for i in range(10)])

    assert "country" not in detect_quasi_identifiers(df)


# ── The false-negative that shipped ───────────────────────────────────────────


def test_a_fully_reidentifiable_table_is_never_reported_as_safe():
    """Regression: auto-detection used to drop unique-per-row quasi-identifiers.

    A 50-row table whose age and pincode were unique per row had those columns
    excluded as "keys in disguise", leaving only gender. The audit then reported
    k=25, zero flagged rows and target_met=True for a table in which every
    single row was uniquely identifiable.
    """
    df = pd.DataFrame(
        [
            {"age": str(20 + i), "pincode": str(500000 + i), "gender": "M" if i % 2 else "F"}
            for i in range(50)
        ]
    )

    detected = detect_quasi_identifiers(df)
    assert "age" in detected, "a unique-per-row age is the most identifying column"
    assert "pincode" in detected

    report = audit_dataframe(df, k_target=5)
    assert report.original_k == 1
    assert len(report.original_risky_rows) == 50
    assert report.final_k >= 5


def test_columns_dropped_for_cardinality_are_named_in_the_report():
    """An excluded column must be visible, not silently shrink the risk."""
    df = pd.DataFrame(
        [{"ref_code": f"zz-{i}", "gender": "M" if i % 2 else "F"} for i in range(40)]
    )

    assert "ref_code" in excluded_for_cardinality(df)
    report = audit_dataframe(df, k_target=5)
    assert any("excluded from the audit" in note for note in report.notes)


# ── Values that look alike ────────────────────────────────────────────────────


def test_surrounding_whitespace_does_not_split_a_group():
    df = pd.DataFrame([{"gender": "M " if i % 2 else "M"} for i in range(10)])
    assert compute_k(df, ["gender"]) == 10


def test_missing_values_group_together_rather_than_being_dropped():
    """groupby drops NaN keys by default — that would hide whole rows."""
    df = pd.DataFrame({"age": ["30", None, "30", None], "gender": ["M"] * 4})
    classes = sorted(c.size for c in __import__(
        "core.k_anonymity.grouping", fromlist=["equivalence_classes"]
    ).equivalence_classes(df, ["age", "gender"]))

    assert sum(classes) == 4, "every row must land in some equivalence class"


def test_unicode_values_group_correctly():
    df = pd.DataFrame([{"city": "मुंबई" if i % 2 else "दिल्ली"} for i in range(10)])
    assert compute_k(df, ["city"]) == 5


@pytest.mark.parametrize(
    "values,expected_k",
    [
        (["Male", "male"] * 5, 5),      # case differs -> separate groups
        (["30", "30.0"] * 5, 5),        # numeric formatting differs
    ],
)
def test_inconsistent_formatting_splits_groups_conservatively(values, expected_k):
    """Not normalising case or number format understates k, which is the safe
    direction: it reports more risk than exists, never less."""
    df = pd.DataFrame({"gender": values})
    assert compute_k(df, ["gender"]) == expected_k


def test_duplicate_quasi_identifier_columns_do_not_corrupt_grouping():
    df = pd.DataFrame({"age": ["30"] * 6 + ["40"] * 6})
    once = audit_dataframe(df, quasi_identifiers=["age"], k_target=5)
    twice = audit_dataframe(df, quasi_identifiers=["age", "age"], k_target=5)

    assert once.original_k == twice.original_k


# ── The report must agree with reality ────────────────────────────────────────


def _random_table(rng):
    n = rng.choice([3, 7, 15, 40, 120])
    columns = {}
    for kind in rng.sample(["age", "pincode", "gender", "blood_group"], rng.randint(1, 4)):
        if kind == "age":
            columns[kind] = [str(rng.randint(18, 90)) for _ in range(n)]
        elif kind == "pincode":
            columns[kind] = [str(rng.randint(110000, 999999)) for _ in range(n)]
        elif kind == "gender":
            columns[kind] = [rng.choice("MF") for _ in range(n)]
        else:
            columns[kind] = [rng.choice(["O+", "A-", "B+", "AB-"]) for _ in range(n)]
    return pd.DataFrame(columns)


@pytest.mark.parametrize("seed", range(25))
def test_report_numbers_survive_independent_recomputation(seed):
    """Every headline figure must be reproducible from the inputs."""
    rng = random.Random(seed)
    df = _random_table(rng)
    k_target = rng.choice([2, 5, 10, 20])

    report = audit_dataframe(df, k_target=k_target)
    qis = report.quasi_identifiers
    if not qis:
        pytest.skip("no quasi-identifiers detected for this shape")

    assert report.original_k == compute_k(df, qis)
    assert len(report.original_risky_rows) == len(risky_rows(df, qis, k_target))
    assert report.original_k <= len(df)
    assert report.final_k <= len(df)
    assert 0.0 <= report.utility_loss <= 1.0
    assert report.values_changed <= report.total_values
    assert report.suppressed_rows <= len(df)
    if report.target_met:
        assert report.final_k >= k_target


def test_final_k_matches_the_generalized_data_it_describes():
    rows = [
        {"age": str(30 + (i % 3)), "pincode": "380001", "gender": "M" if i % 2 else "F"}
        for i in range(12)
    ]
    rows.append({"age": "71", "pincode": "560099", "gender": "M"})
    df = pd.DataFrame(rows)

    report = audit_dataframe(df, k_target=5)
    generalized, _steps, suppressed = generalize_until_k(df, report.quasi_identifiers, 5)
    released = generalized.drop(index=suppressed, errors="ignore")

    assert report.final_k == compute_k(released, report.quasi_identifiers)
    assert report.suppressed_rows == len(suppressed)


def test_adding_a_quasi_identifier_can_only_lower_k():
    df = _random_table(random.Random(99))
    columns = list(df.columns)
    if len(columns) < 2:
        pytest.skip("need at least two columns")

    assert compute_k(df, columns) <= compute_k(df, columns[:1])


def test_generalization_never_increases_distinct_values():
    """Widening a column must coarsen it, never refine it."""
    df = pd.DataFrame([{"age": str(18 + i), "pincode": str(110000 + i)} for i in range(60)])
    qis = ["age", "pincode"]
    generalized, steps, _ = generalize_until_k(df, qis, k_target=5)

    assert steps
    for column in qis:
        assert generalized[column].nunique() <= df[column].nunique()


def test_flagged_rows_never_carry_values():
    df = pd.DataFrame([{"age": str(20 + i), "pincode": str(500000 + i)} for i in range(10)])
    payload = audit_dataframe(df, k_target=5).to_dict()

    for row in payload["before"]["flagged_rows"]:
        assert set(row) == {"row_index", "group_size"}
    assert "500000" not in str(payload["before"]["flagged_rows"])


# ── Known gaps ────────────────────────────────────────────────────────────────
#
# These assert that a limitation is still a limitation. When one is closed, the
# test fails and forces the write-up to be updated rather than going stale.


def test_gap_homogeneous_sensitive_values_still_pass():
    """k-anonymity does not stop attribute disclosure (no l-diversity).

    Every row in each equivalence class shares one diagnosis, so knowing
    someone's age and pincode reveals their diagnosis — yet k=5 passes.
    """
    rows = [{"age": "30", "pincode": "380001", "diagnosis": "HIV+"} for _ in range(5)]
    rows += [{"age": "40", "pincode": "380002", "diagnosis": "Flu"} for _ in range(5)]

    report = audit_dataframe(
        pd.DataFrame(rows), quasi_identifiers=["age", "pincode"], k_target=5
    )

    assert report.target_met is True, (
        "if this now fails, l-diversity was added — update the limitations list"
    )


def test_gap_only_the_first_sheet_of_a_workbook_is_audited(tmp_path):
    """Sheets beyond the first are not measured — but must be announced."""
    path = tmp_path / "book.xlsx"
    with pd.ExcelWriter(path, engine="openpyxl") as writer:
        pd.DataFrame([{"gender": "M"}] * 10).to_excel(writer, sheet_name="Summary", index=False)
        pd.DataFrame(
            [{"age": str(20 + i)} for i in range(10)]
        ).to_excel(writer, sheet_name="Patients", index=False)

    report = audit_file(str(path), k_target=5)

    assert "Patients" not in str(report.quasi_identifiers)
    assert any("Patients" in note for note in report.notes), (
        "an unaudited sheet must be named in the report"
    )


def test_gap_sql_without_a_trailing_semicolon_is_not_parsed():
    with pytest.raises(UnsupportedTabularFormat):
        load_sql("INSERT INTO t (a,b) VALUES ('1','2')")


def test_gap_sql_escaped_quotes_lose_the_escape():
    """O''Brien becomes OBrien — grouping still works, the value is altered."""
    df = load_sql("INSERT INTO t (name,age) VALUES ('O''Brien','30');")
    assert df.iloc[0]["name"] == "OBrien"


def test_gap_sql_null_becomes_the_literal_string():
    df = load_sql("INSERT INTO t (name,age) VALUES (NULL,'30');")
    assert df.iloc[0]["name"] == "NULL"


def test_sql_multi_row_values_are_parsed():
    df = load_sql("INSERT INTO t (a,b) VALUES ('1','2'),('3','4');")
    assert len(df) == 2


# ── Scale ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("rows", [20_000])
def test_large_table_completes_in_reasonable_time(rows):
    import time

    df = pd.DataFrame(
        [
            {"age": str(18 + i % 70), "pincode": str(110000 + i % 900), "gender": "MF"[i % 2]}
            for i in range(rows)
        ]
    )
    started = time.time()
    report = audit_dataframe(df, k_target=5)
    elapsed = time.time() - started

    assert report.original_k >= 1
    assert elapsed < 30, f"{rows} rows took {elapsed:.1f}s"
