"""The residual-risk (k-anonymity) module, unit level."""

import pandas as pd
import pytest

from core.k_anonymity import (
    audit_dataframe,
    audit_file,
    compute_k,
    detect_quasi_identifiers,
    equivalence_classes,
    generalize_until_k,
    risky_rows,
)
from core.k_anonymity.generalization import SUPPRESSED, choose_strategy
from core.k_anonymity.tabular import UnsupportedTabularFormat, load_sql


# ── Fixtures ──────────────────────────────────────────────────────────────────


@pytest.fixture
def k1_dataset():
    """A masked table with one row that is unique on its quasi-identifiers.

    Twelve rows share age 30-32 / pincode 380001 / one of two genders, so they
    sit in groups of six. The thirteenth row — age 71, pincode 560099 — is
    alone, which pins k at 1.
    """
    rows = [
        {
            "name": "[REDACTED]",
            "age": str(30 + (i % 3)),
            "pincode": "380001",
            "gender": "M" if i % 2 else "F",
            "blood_group": "O+",
        }
        for i in range(12)
    ]
    rows.append(
        {
            "name": "[REDACTED]",
            "age": "71",
            "pincode": "560099",
            "gender": "M",
            "blood_group": "AB-",
        }
    )
    return pd.DataFrame(rows)


@pytest.fixture
def bandable_dataset():
    """Ages spread one-per-year, so every group starts too small.

    120 rows over 60 distinct ages and two genders gives groups of one; 5-year
    bands merge them without any row needing suppression.
    """
    return pd.DataFrame(
        [
            {
                "age": str(20 + (i % 60)),
                "pincode": "560001",
                "gender": "M" if (i // 60) % 2 else "F",
            }
            for i in range(120)
        ]
    )


# ── Equivalence classes and k ─────────────────────────────────────────────────


def test_k_is_the_size_of_the_smallest_equivalence_class():
    df = pd.DataFrame(
        {
            "age": ["30", "30", "30", "40", "40"],
            "gender": ["M", "M", "M", "F", "F"],
        }
    )
    assert compute_k(df, ["age", "gender"]) == 2
    assert len(equivalence_classes(df, ["age", "gender"])) == 2


def test_known_k1_case_is_detected(k1_dataset):
    quasi_identifiers = ["age", "pincode", "gender", "blood_group"]

    assert compute_k(k1_dataset, quasi_identifiers) == 1

    flagged = risky_rows(k1_dataset, quasi_identifiers, k_target=5)
    unique = [row for row in flagged if row.group_size == 1]
    assert len(unique) == 1
    assert unique[0].row_index == 12  # the outlier row


def test_flagged_rows_carry_no_values(k1_dataset):
    flagged = risky_rows(k1_dataset, ["age", "pincode"], k_target=5)
    assert flagged
    for row in flagged:
        assert set(row.to_dict()) == {"row_index", "group_size"}


def test_more_columns_can_only_lower_k(k1_dataset):
    k_two = compute_k(k1_dataset, ["age", "gender"])
    k_four = compute_k(k1_dataset, ["age", "gender", "pincode", "blood_group"])
    assert k_four <= k_two


def test_empty_quasi_identifier_list_means_no_grouping():
    df = pd.DataFrame({"age": ["30", "40"]})
    assert compute_k(df, []) == 2


# ── Quasi-identifier detection ────────────────────────────────────────────────


def test_auto_detection_picks_quasi_identifiers_not_direct_identifiers(k1_dataset):
    detected = detect_quasi_identifiers(k1_dataset)

    assert set(detected) == {"age", "pincode", "gender", "blood_group"}
    assert "name" not in detected


def test_auto_detection_skips_high_cardinality_key_columns():
    df = pd.DataFrame(
        {
            "record_ref": [f"ref-{i}" for i in range(50)],
            "gender": ["M" if i % 2 else "F" for i in range(50)],
        }
    )
    detected = detect_quasi_identifiers(df)

    assert "gender" in detected
    assert "record_ref" not in detected


def test_auto_detection_skips_columns_holding_direct_identifier_values():
    df = pd.DataFrame(
        {
            "contact": [f"user{i}@example.com" for i in range(20)],
            "city": ["Pune" if i % 2 else "Delhi" for i in range(20)],
        }
    )
    assert detect_quasi_identifiers(df) == ["city"]


# ── Generalization ────────────────────────────────────────────────────────────


def test_numeric_columns_are_bucketed_into_bands():
    df = pd.DataFrame({"age": ["31", "33", "47"]})
    strategy = choose_strategy(df, "age")

    assert strategy.kind == "numeric_band"
    banded = list(strategy.apply(df["age"], level=1))
    assert banded == ["30-34", "30-34", "45-49"]
    assert "5-unit bands" in strategy.describe(1)


def test_bands_widen_at_each_level():
    df = pd.DataFrame({"age": ["31"]})
    strategy = choose_strategy(df, "age")

    assert strategy.apply(df["age"], level=1)[0] == "30-34"
    assert strategy.apply(df["age"], level=2)[0] == "30-39"
    assert strategy.apply(df["age"], level=3)[0] == "20-39"


def test_pincode_is_truncated_to_a_prefix():
    df = pd.DataFrame({"pincode": ["380001", "380015", "560099"]})
    strategy = choose_strategy(df, "pincode")

    assert strategy.kind == "prefix_truncate"
    truncated = list(strategy.apply(df["pincode"], level=1))
    assert truncated == ["380***", "380***", "560***"]
    assert "first 3 characters" in strategy.describe(1)


def test_generalization_raises_k_to_the_target(bandable_dataset):
    quasi_identifiers = ["age", "pincode", "gender"]
    assert compute_k(bandable_dataset, quasi_identifiers) < 5

    generalized, steps, suppressed = generalize_until_k(
        bandable_dataset, quasi_identifiers, k_target=5
    )

    assert compute_k(generalized, quasi_identifiers) >= 5
    assert steps
    assert suppressed == []
    assert {step.column for step in steps} <= set(quasi_identifiers)


def test_generalization_leaves_a_compliant_table_alone():
    df = pd.DataFrame({"age": ["30"] * 10 + ["40"] * 10})
    generalized, steps, suppressed = generalize_until_k(df, ["age"], k_target=5)

    assert steps == []
    assert suppressed == []
    assert list(generalized["age"]) == list(df["age"])


# ── End-to-end report ─────────────────────────────────────────────────────────


def test_report_lifts_k1_to_the_target_and_shows_the_work(k1_dataset):
    report = audit_dataframe(k1_dataset, k_target=5, filename="masked.csv")

    assert report.original_k == 1
    assert report.original_unique_rows == 1
    assert report.final_k >= 5
    assert report.target_met is True
    assert report.final_risky_rows == []
    assert report.generalization_steps
    assert 0.0 < report.utility_loss <= 1.0

    payload = report.to_dict()
    assert payload["before"]["k"] == 1
    assert payload["after"]["k"] >= 5
    assert payload["columns_generalized"]
    assert payload["values_changed"] > 0
    assert payload["k_target"] == 5


def test_report_names_the_columns_driving_the_risk(k1_dataset):
    report = audit_dataframe(k1_dataset, k_target=5)
    risk = report.to_dict()["column_risk"]

    assert risk
    assert {entry["column"] for entry in risk} == set(report.quasi_identifiers)
    for entry in risk:
        assert entry["distinct_values"] >= 1
        assert 0.0 <= entry["cardinality_ratio"] <= 1.0


def test_report_flags_rows_by_position_only(k1_dataset):
    payload = audit_dataframe(k1_dataset, k_target=5).to_dict()

    assert payload["before"]["rows_below_target"] == 13
    for row in payload["before"]["flagged_rows"]:
        assert set(row) == {"row_index", "group_size"}

    # No cell value from the table may appear anywhere in the report.
    serialized = str(payload)
    assert "560099" not in serialized
    assert "AB-" not in serialized


def test_explicit_quasi_identifiers_are_respected(k1_dataset):
    report = audit_dataframe(
        k1_dataset, quasi_identifiers=["age", "gender"], k_target=5
    )

    assert report.quasi_identifiers == ["age", "gender"]
    assert report.quasi_identifier_source == "explicit"


def test_unknown_quasi_identifier_column_is_an_error(k1_dataset):
    with pytest.raises(ValueError, match="not found"):
        audit_dataframe(k1_dataset, quasi_identifiers=["nope"], k_target=5)


def test_compliant_table_reports_no_change_needed():
    df = pd.DataFrame(
        {"age": ["30"] * 10 + ["40"] * 10, "gender": ["M"] * 10 + ["F"] * 10}
    )
    report = audit_dataframe(df, k_target=5)

    assert report.original_k == 10
    assert report.final_k == 10
    assert report.generalization_steps == []
    assert report.values_changed == 0
    assert report.utility_loss == 0.0
    assert report.target_met is True


def test_outlier_rows_are_suppressed_rather_than_blurring_the_table(k1_dataset):
    report = audit_dataframe(k1_dataset, k_target=5)

    assert report.suppressed_rows == 1
    assert any("withheld" in note for note in report.notes)
    # Suppression is cheaper than widening every column to its limit.
    assert report.utility_loss < 1.0


def test_a_table_with_no_detectable_quasi_identifiers_fails_closed():
    """Nothing to group on is reported as not-passing, not as a clean bill."""
    df = pd.DataFrame({"case_ref": [f"ref-{i}" for i in range(20)]})
    report = audit_dataframe(df, k_target=5)

    assert report.quasi_identifiers == []
    assert report.target_met is False
    assert any("auto-detected" in note for note in report.notes)


def test_target_cannot_be_met_on_a_table_that_is_too_small():
    """A target above the row count is impossible — and must cost nothing.

    k can never exceed the number of rows, so generalizing here would blur the
    data without ever reaching the target. The audit reports the shortfall and
    leaves the table alone.
    """
    df = pd.DataFrame({"age": ["30", "41", "52"], "gender": ["M", "F", "M"]})
    report = audit_dataframe(df, k_target=10)

    assert report.target_met is False
    assert any("unreachable" in note for note in report.notes)
    assert report.generalization_steps == []
    assert report.suppressed_rows == 0
    assert report.values_changed == 0
    assert report.utility_loss == 0.0
    # Crucially, it must not "reach" the target by emptying the dataset.
    assert report.final_k == report.original_k


def test_futile_generalization_is_rolled_back():
    """If widening buys no k at all, the original values are handed back."""
    rows = [
        {"age": str(30 + (i % 3)), "pincode": "380001", "gender": "M" if i % 2 else "F"}
        for i in range(12)
    ] + [{"age": "71", "pincode": "560099", "gender": "M"}]
    df = pd.DataFrame(rows)

    # k=13 would need every row in one group; the loop cannot get there.
    report = audit_dataframe(df, k_target=13)

    assert report.target_met is False
    assert report.final_k == report.original_k
    assert report.values_changed == 0, "paid utility cost for no gain"
    assert report.utility_loss == 0.0


def test_generalization_can_be_skipped(k1_dataset):
    report = audit_dataframe(k1_dataset, k_target=5, generalize=False)

    assert report.original_k == 1
    assert report.final_k == 1
    assert report.generalization_steps == []


# ── File loading ──────────────────────────────────────────────────────────────


def test_audit_reads_a_masked_csv(tmp_path, k1_dataset):
    path = tmp_path / "masked.csv"
    k1_dataset.to_csv(path, index=False)

    report = audit_file(str(path), k_target=5)
    assert report.original_k == 1
    assert report.final_k >= 5


def test_audit_reads_a_masked_xlsx(tmp_path, k1_dataset):
    path = tmp_path / "masked.xlsx"
    k1_dataset.to_excel(path, index=False)

    report = audit_file(str(path), k_target=5)
    assert report.row_count == 13


def test_sql_exports_are_parsed_into_rows():
    df = load_sql(
        "INSERT INTO patients (age, pincode, gender) VALUES ('31', '380001', 'M');\n"
        "INSERT INTO patients (age, pincode, gender) VALUES ('32', '380001', 'F');\n"
    )

    assert list(df.columns) == ["age", "pincode", "gender"]
    assert len(df) == 2
    assert df.iloc[0]["pincode"] == "380001"


def test_sql_values_containing_commas_survive_parsing():
    df = load_sql(
        "INSERT INTO people (city, age) VALUES ('Pune, Maharashtra', '31');"
    )
    assert df.iloc[0]["city"] == "Pune, Maharashtra"


def test_unsupported_format_is_rejected(tmp_path):
    path = tmp_path / "notes.pdf"
    path.write_bytes(b"%PDF-1.4")

    with pytest.raises(UnsupportedTabularFormat):
        audit_file(str(path))


# ── Guard rails ───────────────────────────────────────────────────────────────


def test_suppressed_rows_use_the_suppression_marker(k1_dataset):
    quasi_identifiers = ["age", "pincode", "gender", "blood_group"]
    generalized, _steps, suppressed = generalize_until_k(
        k1_dataset, quasi_identifiers, k_target=5
    )

    assert suppressed == [12]
    for column in quasi_identifiers:
        assert generalized.loc[12, column] == SUPPRESSED


def test_k_target_must_be_positive(k1_dataset):
    with pytest.raises(ValueError, match="at least 1"):
        audit_dataframe(k1_dataset, k_target=0)
