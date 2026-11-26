"""Equivalence-class grouping and the k computation.

k = the size of the smallest equivalence class, where an equivalence class is
the set of rows sharing identical values across all quasi-identifier columns.
"""

from typing import List, Sequence

import pandas as pd

from .models import ColumnRisk, EquivalenceClassSummary, RiskyRow


def _as_key_frame(df: pd.DataFrame, quasi_identifiers: Sequence[str]) -> pd.DataFrame:
    """Normalize the QI columns to strings so grouping is well-defined.

    Missing values become the literal "*" so that they group together rather
    than being silently dropped by ``groupby`` (which skips NaN keys).
    """
    cols = {}
    for col in quasi_identifiers:
        series = df[col]
        cols[col] = series.astype("string").fillna("*").str.strip()
    return pd.DataFrame(cols, index=df.index)


def equivalence_classes(
    df: pd.DataFrame, quasi_identifiers: Sequence[str]
) -> List[EquivalenceClassSummary]:
    """Group rows by their quasi-identifier combination."""
    if not quasi_identifiers or df.empty:
        return []

    keys = _as_key_frame(df, quasi_identifiers)
    columns = list(quasi_identifiers)
    # A single-column groupby is given the bare column name: passing a one-item
    # list makes pandas yield scalar keys and warn about the coming change.
    grouped = keys.groupby(
        columns[0] if len(columns) == 1 else columns, dropna=False, sort=False
    )

    classes: List[EquivalenceClassSummary] = []
    for key, index in grouped.groups.items():
        key_tuple = key if isinstance(key, tuple) else (key,)
        row_indexes = [int(i) for i in index]
        classes.append(
            EquivalenceClassSummary(
                key=key_tuple, size=len(row_indexes), row_indexes=row_indexes
            )
        )
    return classes


def compute_k(df: pd.DataFrame, quasi_identifiers: Sequence[str]) -> int:
    """k for the dataset: the size of the smallest equivalence class.

    An empty dataset or an empty quasi-identifier list has no re-identification
    risk to measure, so k is reported as the row count (or 0 when there are no
    rows) rather than 1.
    """
    if df.empty:
        return 0
    if not quasi_identifiers:
        return len(df)

    classes = equivalence_classes(df, quasi_identifiers)
    if not classes:
        return 0
    return min(c.size for c in classes)


def risky_rows(
    df: pd.DataFrame, quasi_identifiers: Sequence[str], k_target: int
) -> List[RiskyRow]:
    """Rows whose equivalence class is smaller than ``k_target``.

    Returns positions and group sizes only — never the row contents.
    """
    flagged: List[RiskyRow] = []
    for cls in equivalence_classes(df, quasi_identifiers):
        if cls.size < k_target:
            flagged.extend(
                RiskyRow(row_index=idx, group_size=cls.size) for idx in cls.row_indexes
            )
    flagged.sort(key=lambda r: (r.group_size, r.row_index))
    return flagged


def unique_row_count(df: pd.DataFrame, quasi_identifiers: Sequence[str]) -> int:
    """How many rows are alone in their equivalence class (k=1 rows)."""
    return sum(
        cls.size for cls in equivalence_classes(df, quasi_identifiers) if cls.size == 1
    )


def rank_column_risk(
    df: pd.DataFrame, quasi_identifiers: Sequence[str]
) -> List[ColumnRisk]:
    """Rank quasi-identifiers by how much each one drives re-identification.

    For each column we recompute k with that column removed. A large increase
    means that column was the thing splitting rows into tiny groups.
    """
    if df.empty or not quasi_identifiers:
        return []

    base_k = compute_k(df, quasi_identifiers)
    row_count = len(df)
    ranked: List[ColumnRisk] = []

    for col in quasi_identifiers:
        remaining = [c for c in quasi_identifiers if c != col]
        k_without = compute_k(df, remaining) if remaining else row_count
        distinct = int(df[col].astype("string").fillna("*").nunique())
        ranked.append(
            ColumnRisk(
                column=col,
                distinct_values=distinct,
                cardinality_ratio=distinct / row_count if row_count else 0.0,
                k_without_column=k_without,
                risk_contribution=max(0, k_without - base_k),
            )
        )

    ranked.sort(key=lambda c: (-c.risk_contribution, -c.cardinality_ratio, c.column))
    return ranked
