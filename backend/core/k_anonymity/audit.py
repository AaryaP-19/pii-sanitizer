"""The residual-risk audit: measure k, generalize, report before/after.

This runs AFTER masking and is completely independent of the regex/Gemini
detection and masking logic — it only reads the already-masked table.
"""

import os
from typing import List, Optional, Sequence

import pandas as pd

from .generalization import generalize_until_k, generalize_until_k_and_l
from .grouping import (
    compute_k,
    equivalence_classes,
    rank_column_risk,
    risky_rows,
    unique_row_count,
)
from .models import KAnonymityReport
from .diversity import (
    DEFAULT_L_TARGET,
    SensitiveColumnMissing,
    diversity_summary,
    global_distinct_values,
    is_l_achievable,
)
from .quasi_identifiers import (
    detect_quasi_identifiers,
    excluded_for_cardinality,
    likely_identifier_columns,
)
from .tabular import load_table, load_table_from_bytes, unaudited_sheet_names

DEFAULT_K_TARGET = 5


def audit_dataframe(
    df: pd.DataFrame,
    quasi_identifiers: Optional[Sequence[str]] = None,
    k_target: int = DEFAULT_K_TARGET,
    filename: str = "dataset",
    generalize: bool = True,
    sensitive_column: Optional[str] = None,
    l_target: int = DEFAULT_L_TARGET,
) -> KAnonymityReport:
    """Run the residual-risk audit over an already-masked table.

    Passing ``sensitive_column`` additionally checks l-diversity: whether each
    equivalence class holds at least ``l_target`` distinct values of that
    attribute. Without it the audit measures k-anonymity only, exactly as
    before.
    """
    if k_target < 1:
        raise ValueError("k_target must be at least 1.")
    if sensitive_column is not None and l_target < 1:
        raise ValueError("l_target must be at least 1.")

    df = df.reset_index(drop=True)
    notes: List[str] = []

    if quasi_identifiers:
        missing = [c for c in quasi_identifiers if c not in df.columns]
        if missing:
            raise ValueError(
                f"Quasi-identifier column(s) not found in the file: {', '.join(missing)}"
            )
        qi_columns = [str(c) for c in quasi_identifiers]
        qi_source = "explicit"
    else:
        # The sensitive attribute is the thing l-diversity protects, so it must
        # never also be grouped on. Auto-detection would otherwise pick a
        # low-cardinality column like "diagnosis" as a quasi-identifier and the
        # audit would reject its own default configuration.
        qi_columns = detect_quasi_identifiers(
            df, exclude=[sensitive_column] if sensitive_column else ()
        )
        qi_source = "auto-detected"
        if not qi_columns:
            notes.append(
                "No quasi-identifier columns could be auto-detected; pass them "
                "explicitly to audit this file."
            )
        likely_ids = likely_identifier_columns(df)
        if likely_ids:
            # Advisory only — these columns are still audited and generalized.
            # Flagging them lets a human choose suppression instead, without
            # the detector silently dropping a demographic it misread as a key.
            named = ", ".join(entry["column"] for entry in likely_ids)
            notes.append(
                f"Column(s) that look like record identifiers: {named}. "
                "Suppressing them outright is usually better than generalizing "
                "them. They remain included in this audit."
            )

        skipped = excluded_for_cardinality(df)
        if skipped:
            # The audit only measures the columns it grouped on. Saying which
            # ones were left out keeps a wrongly-dropped column visible instead
            # of quietly shrinking the risk being reported.
            notes.append(
                "Column(s) excluded from the audit as too unique to group on: "
                f"{', '.join(skipped)}. If any of these identify people, pass "
                "the quasi-identifiers explicitly."
            )

    # ── l-diversity setup ────────────────────────────────────────────────
    pursue_l = False
    l_achievable: Optional[bool] = None
    original_l: Optional[int] = None
    original_failing = 0
    original_homogeneous = 0

    if sensitive_column is not None:
        if sensitive_column not in df.columns:
            raise SensitiveColumnMissing(
                f"Sensitive column '{sensitive_column}' not found in the file. "
                f"Available columns: {', '.join(str(c) for c in df.columns)}"
            )
        if sensitive_column in qi_columns:
            raise ValueError(
                f"'{sensitive_column}' cannot be both a quasi-identifier and the "
                "sensitive attribute."
            )

        l_achievable = is_l_achievable(df, sensitive_column, l_target)
        if qi_columns:
            before = diversity_summary(df, qi_columns, sensitive_column, l_target)
            original_l = before["l"]
            original_failing = before["groups_failing"]
            original_homogeneous = before["groups_homogeneous"]

        if not l_achievable:
            # Fewer than l_target distinct values exist anywhere in the column,
            # so no regrouping can diversify it. Say so instead of blurring the
            # table in pursuit of a target that cannot be reached.
            notes.append(
                f"l={l_target} is unachievable for '{sensitive_column}': the "
                f"column holds only "
                f"{global_distinct_values(df, sensitive_column)} distinct "
                "value(s) in the entire table. No generalization or suppression "
                "can create diversity that is not in the data."
            )
        else:
            pursue_l = True

    original_k = compute_k(df, qi_columns)
    original_flagged = risky_rows(df, qi_columns, k_target)
    original_classes = len(equivalence_classes(df, qi_columns))
    original_uniques = unique_row_count(df, qi_columns)
    column_risk = rank_column_risk(df, qi_columns)

    total_values = len(df) * len(qi_columns)

    # k can never exceed the number of rows, so a target above the row count is
    # unreachable by any amount of generalization. Say so rather than blurring
    # the whole table on the way to failing anyway.
    unreachable = bool(qi_columns) and k_target > len(df)

    # Meeting k is not reason enough to stop when diversity was also asked for:
    # a table can be comfortably k-anonymous and still have every group share
    # one diagnosis. Only short-circuit when nothing is left to fix.
    diversity_outstanding = pursue_l and original_failing > 0
    k_satisfied = original_k >= k_target and not diversity_outstanding

    if not qi_columns or not generalize or k_satisfied or unreachable:
        if original_k >= k_target and qi_columns and not diversity_outstanding:
            notes.append(
                f"Original k={original_k} already meets the target; no "
                "generalization was applied."
            )
        elif unreachable:
            notes.append(
                f"k={k_target} is unreachable: the table has only {len(df)} row(s), "
                f"so no grouping can put {k_target} people in every group. "
                "No generalization was applied — release a larger dataset or "
                "lower the target."
            )
        return KAnonymityReport(
            filename=filename,
            row_count=len(df),
            quasi_identifiers=qi_columns,
            quasi_identifier_source=qi_source,
            k_target=k_target,
            original_k=original_k,
            original_risky_rows=original_flagged,
            original_unique_rows=original_uniques,
            original_equivalence_classes=original_classes,
            final_k=original_k,
            final_risky_rows=original_flagged,
            final_unique_rows=original_uniques,
            final_equivalence_classes=original_classes,
            generalization_steps=[],
            column_risk=column_risk,
            values_changed=0,
            total_values=total_values,
            target_met=bool(qi_columns) and original_k >= k_target,
            notes=notes,
            sensitive_column=sensitive_column,
            l_target=l_target if sensitive_column is not None else 0,
            original_l=original_l,
            final_l=original_l,
            original_failing_groups=original_failing,
            final_failing_groups=original_failing,
            original_homogeneous_groups=original_homogeneous,
            l_achievable=l_achievable,
        )

    if pursue_l:
        generalized, steps, suppressed_indexes = generalize_until_k_and_l(
            df, qi_columns, k_target, sensitive_column, l_target
        )
    else:
        generalized, steps, suppressed_indexes = generalize_until_k(
            df, qi_columns, k_target
        )

    # Suppressed rows are withheld from the release, so the k of what actually
    # ships is measured over the rows that remain.
    released = generalized.drop(index=suppressed_indexes, errors="ignore")

    final_k = compute_k(released, qi_columns)
    final_flagged = risky_rows(released, qi_columns, k_target)
    values_changed = _count_changed_cells(df, generalized, qi_columns)
    target_met = final_k >= k_target and not final_flagged

    # Measure diversity on what actually ships: generalized quasi-identifiers
    # alongside the untouched sensitive column.
    final_l: Optional[int] = None
    final_failing = 0
    group_detail: List[dict] = []
    rows_suppressed_for_diversity = 0

    if sensitive_column is not None and qi_columns and len(released):
        released_with_sensitive = released.join(df[sensitive_column])
        after = diversity_summary(
            released_with_sensitive, qi_columns, sensitive_column, l_target
        )
        final_l = after["l"]
        final_failing = after["groups_failing"]
        group_detail = after["group_detail"]

        # Rows withheld that were in a group failing diversity but not failing
        # k — those are the ones suppression had to rescue for l alone.
        if suppressed_indexes:
            k_only_residual = {
                r.row_index for r in risky_rows(generalized, qi_columns, k_target)
            }
            rows_suppressed_for_diversity = len(
                [i for i in suppressed_indexes if i not in k_only_residual]
            )

        if final_failing:
            notes.append(
                f"{final_failing} group(s) still hold fewer than {l_target} "
                f"distinct '{sensitive_column}' values. Membership of those "
                "groups still reveals the sensitive value."
            )
        if original_homogeneous:
            notes.append(
                f"{original_homogeneous} group(s) were fully homogeneous before "
                f"generalization: every row shared one '{sensitive_column}' value."
            )

    if suppressed_indexes:
        notes.append(
            f"{len(suppressed_indexes)} outlier row(s) could not be generalized "
            f"into a group of {k_target} and must be withheld from the release."
        )
    if not target_met:
        if k_target > len(df):
            notes.append(
                f"k={k_target} is unreachable: the table has only {len(df)} row(s), "
                f"so no grouping can put {k_target} people in every group. "
                "Release a larger dataset or lower the target."
            )
        else:
            notes.append(
                f"Could not reach k={k_target} on {len(released)} releasable row(s). "
                "Release a larger dataset or lower the target."
            )

    return KAnonymityReport(
        filename=filename,
        row_count=len(df),
        quasi_identifiers=qi_columns,
        quasi_identifier_source=qi_source,
        k_target=k_target,
        original_k=original_k,
        original_risky_rows=original_flagged,
        original_unique_rows=original_uniques,
        original_equivalence_classes=original_classes,
        final_k=final_k,
        final_risky_rows=final_flagged,
        final_unique_rows=unique_row_count(released, qi_columns),
        final_equivalence_classes=len(equivalence_classes(released, qi_columns)),
        generalization_steps=steps,
        column_risk=column_risk,
        values_changed=values_changed,
        total_values=total_values,
        target_met=target_met,
        suppressed_rows=len(suppressed_indexes),
        notes=notes,
        sensitive_column=sensitive_column,
        l_target=l_target if sensitive_column is not None else 0,
        original_l=original_l,
        final_l=final_l,
        original_failing_groups=original_failing,
        final_failing_groups=final_failing,
        original_homogeneous_groups=original_homogeneous,
        rows_suppressed_for_diversity=rows_suppressed_for_diversity,
        l_achievable=l_achievable,
        group_diversity=group_detail,
    )


def _count_changed_cells(
    before: pd.DataFrame, after: pd.DataFrame, columns: Sequence[str]
) -> int:
    """Utility-loss metric: how many quasi-identifier cells were rewritten."""
    changed = 0
    for col in columns:
        left = before[col].astype("string").fillna("*").str.strip()
        right = after[col].astype("string").fillna("*").str.strip()
        changed += int((left != right).sum())
    return changed


def audit_file(
    path: str,
    quasi_identifiers: Optional[Sequence[str]] = None,
    k_target: int = DEFAULT_K_TARGET,
    filename: Optional[str] = None,
    generalize: bool = True,
    sensitive_column: Optional[str] = None,
    l_target: int = DEFAULT_L_TARGET,
) -> KAnonymityReport:
    """Run the audit on a masked CSV / XLSX / SQL export on disk."""
    name = filename or os.path.basename(path)
    df, _file_type = load_table(path, name)
    report = audit_dataframe(
        df, quasi_identifiers, k_target, name, generalize,
        sensitive_column=sensitive_column, l_target=l_target,
    )
    _note_unaudited_sheets(report, path, name)
    return report


def audit_bytes(
    data: bytes,
    filename: str,
    quasi_identifiers: Optional[Sequence[str]] = None,
    k_target: int = DEFAULT_K_TARGET,
    generalize: bool = True,
    sensitive_column: Optional[str] = None,
    l_target: int = DEFAULT_L_TARGET,
) -> KAnonymityReport:
    """Run the audit on an uploaded masked file held in memory."""
    df, _file_type = load_table_from_bytes(data, filename)
    report = audit_dataframe(
        df, quasi_identifiers, k_target, filename, generalize,
        sensitive_column=sensitive_column, l_target=l_target,
    )
    _note_unaudited_sheets(report, data, filename)
    return report


def _note_unaudited_sheets(report: KAnonymityReport, source, filename: str) -> None:
    """Record any workbook sheets the audit did not cover."""
    skipped = unaudited_sheet_names(source, filename)
    if skipped:
        report.notes.append(
            f"Only the first sheet was audited. Sheet(s) not covered: "
            f"{', '.join(skipped)}. Audit them separately before release."
        )
