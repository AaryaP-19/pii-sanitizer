"""Generalization strategies and the widening loop.

Numeric quasi-identifiers are bucketed into ranges (age -> 5-year bands);
pincode / location-style columns are truncated to a shorter prefix. Each
successive level widens further; the loop keeps widening the column that is
driving the most risk until every equivalence class reaches ``k_target``.
"""

import math
import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

import pandas as pd

from .grouping import compute_k, equivalence_classes, rank_column_risk, risky_rows
from .models import GeneralizationStep

SUPPRESSED = "*"

PREFIX_COLUMN_HINTS = (
    "pincode", "pin_code", "zip", "zipcode", "postal", "postcode", "location",
    "area_code", "areacode", "gps", "coordinates", "lat", "lon", "longitude",
    "latitude",
)


def _normalize(column: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(column).strip().lower()).strip("_")


def _as_str(series: pd.Series) -> pd.Series:
    return series.astype("string").fillna(SUPPRESSED).str.strip()


def _numeric_fraction(series: pd.Series) -> float:
    values = _as_str(series)
    values = values[values != SUPPRESSED]
    if values.empty:
        return 0.0
    parsed = pd.to_numeric(values, errors="coerce")
    return float(parsed.notna().mean())


# ── Column strategies ─────────────────────────────────────────────────────────


@dataclass
class ColumnStrategy:
    """How one column gets widened, and how far it can go."""

    column: str
    kind: str                # "numeric_band" | "prefix_truncate" | "suppress"
    max_level: int
    base_width: int = 5      # numeric_band: width of a level-1 bucket
    base_prefix: int = 3     # prefix_truncate: characters kept at level 1

    def describe(self, level: int) -> str:
        if level <= 0:
            return "original values"
        if self.kind == "numeric_band":
            return f"{self._width(level)}-unit bands"
        if self.kind == "prefix_truncate":
            keep = self._prefix(level)
            if keep <= 0:
                return "fully suppressed"
            suffix = "s" if keep != 1 else ""
            return f"first {keep} character{suffix}"
        return "fully suppressed"

    def _width(self, level: int) -> int:
        return self.base_width * (2 ** (level - 1))

    def _prefix(self, level: int) -> int:
        return max(0, self.base_prefix - (level - 1))

    def apply(self, series: pd.Series, level: int) -> pd.Series:
        """Return the column generalized to ``level`` (0 = untouched)."""
        if level <= 0:
            return _as_str(series)
        if self.kind == "numeric_band":
            return self._apply_bands(series, self._width(level))
        if self.kind == "prefix_truncate":
            return self._apply_prefix(series, self._prefix(level))
        return pd.Series([SUPPRESSED] * len(series), index=series.index, dtype="string")

    def _apply_bands(self, series: pd.Series, width: int) -> pd.Series:
        values = _as_str(series)
        numeric = pd.to_numeric(values.where(values != SUPPRESSED), errors="coerce")

        def band(raw, num) -> str:
            if pd.isna(num):
                return raw if raw else SUPPRESSED
            low = int(math.floor(float(num) / width) * width)
            return f"{low}-{low + width - 1}"

        return pd.Series(
            [band(v, n) for v, n in zip(values, numeric)],
            index=series.index,
            dtype="string",
        )

    def _apply_prefix(self, series: pd.Series, keep: int) -> pd.Series:
        values = _as_str(series)
        if keep <= 0:
            return pd.Series([SUPPRESSED] * len(series), index=series.index, dtype="string")

        def truncate(value: str) -> str:
            if value == SUPPRESSED or len(value) <= keep:
                return value
            return value[:keep] + SUPPRESSED * (len(value) - keep)

        return pd.Series([truncate(v) for v in values], index=series.index, dtype="string")


def choose_strategy(df: pd.DataFrame, column: str) -> ColumnStrategy:
    """Pick a widening strategy for one quasi-identifier column."""
    norm = _normalize(column)
    series = df[column]
    values = _as_str(series)
    non_empty = values[values != SUPPRESSED]

    looks_like_code = (
        not non_empty.empty
        and bool(non_empty.str.fullmatch(r"\d{4,}").fillna(False).all())
    )
    name_says_prefix = any(hint in norm for hint in PREFIX_COLUMN_HINTS)

    if name_says_prefix or looks_like_code:
        width = int(non_empty.str.len().max()) if not non_empty.empty else 6
        base_prefix = max(1, width - 3)
        return ColumnStrategy(
            column=column,
            kind="prefix_truncate",
            max_level=base_prefix + 1,  # down to a 1-char prefix, then suppression
            base_prefix=base_prefix,
        )

    if _numeric_fraction(series) >= 0.8:
        numeric = pd.to_numeric(non_empty, errors="coerce").dropna()
        spread = float(numeric.max() - numeric.min()) if not numeric.empty else 0.0
        if spread <= 200:
            base_width = 5
        else:
            base_width = max(5, int(10 ** max(0, round(math.log10(spread)) - 1)))
        return ColumnStrategy(
            column=column, kind="numeric_band", max_level=5, base_width=base_width
        )

    return ColumnStrategy(column=column, kind="suppress", max_level=1)


# ── Widening loop ─────────────────────────────────────────────────────────────


def _count_changed(before: pd.Series, after: pd.Series) -> int:
    return int((_as_str(before) != _as_str(after)).sum())


#: Fraction of rows allowed to be withheld rather than generalized away. A few
#: outliers are far cheaper to suppress than to blur the whole table over.
DEFAULT_SUPPRESSION_RATIO = 0.05


def suppression_limit(row_count: int, ratio: float = DEFAULT_SUPPRESSION_RATIO) -> int:
    """How many rows may be withheld instead of driving further generalization."""
    return max(1, int(row_count * ratio))


def _generalize(
    df: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    k_target: int,
    max_iterations: int = 40,
    suppression_ratio: float = DEFAULT_SUPPRESSION_RATIO,
    sensitive_column: Optional[str] = None,
    l_target: int = 1,
) -> Tuple[pd.DataFrame, List[GeneralizationStep], List[int]]:
    """Widen quasi-identifiers until every equivalence class reaches ``k_target``.

    Widening stops once the rows still below the target are few enough to
    withhold (the suppression limit) or once no column can merge anything
    further. Returns ``(generalized_frame, steps, suppressed_row_indexes)``;
    the frame holds only the quasi-identifier columns, generalized in place.
    """
    if df.empty or not quasi_identifiers:
        return df.copy(), [], []

    working = pd.DataFrame(
        {col: _as_str(df[col]) for col in quasi_identifiers}, index=df.index
    )
    original = working.copy()

    strategies = {col: choose_strategy(df, col) for col in quasi_identifiers}
    levels = {col: 0 for col in quasi_identifiers}
    steps: List[GeneralizationStep] = []
    # Columns whose last widening merged nothing — try something else first
    # rather than blurring one column all the way down for nothing.
    stalled: set = set()
    limit = suppression_limit(len(df), suppression_ratio)

    # When a sensitive column is supplied, a row is "residual" if its group
    # fails k OR fails l. Everything else about the loop is unchanged, so the
    # k-only path behaves exactly as before.
    def residual_rows() -> List[int]:
        return _residual_row_indexes(
            working, quasi_identifiers, k_target,
            sensitive=_sensitive_for(df, sensitive_column),
            l_target=l_target,
        )

    for _ in range(max_iterations):
        residual = residual_rows()
        if len(residual) <= limit:
            break

        # Progress is measured by how many equivalence classes remain: a
        # widening that merges nothing has not helped, even if k is still
        # pinned at 1 by an outlier somewhere else in the table.
        classes_before = len(equivalence_classes(working, quasi_identifiers))

        # The stall heuristic ("that widening merged no classes, try another
        # column") keeps the k-only path from over-blurring. It is wrong for
        # l-diversity: merging two homogeneous groups can need several
        # widenings that each look useless on their own — banding age 30 and 40
        # only pays off once the bands are wide enough to coincide. In l mode
        # the loop therefore keeps pushing a column, and the rollback guard at
        # the end still reverts anything that bought nothing.
        pursuing_l = sensitive_column is not None and l_target > 1
        target_column = _pick_next_column(
            working, quasi_identifiers, levels, strategies,
            set() if pursuing_l else stalled,
        )
        if target_column is None:
            # Every column is either fully widened or has stopped buying any k.
            # Blurring further would only cost utility; the rows still below the
            # target are outliers and are handled by suppression instead.
            break

        strategy = strategies[target_column]
        levels[target_column] += 1
        new_values = strategy.apply(df[target_column], levels[target_column])
        changed = _count_changed(original[target_column], new_values)
        working[target_column] = new_values

        steps.append(
            GeneralizationStep(
                column=target_column,
                strategy=strategy.kind,
                level=levels[target_column],
                detail=strategy.describe(levels[target_column]),
                values_changed=changed,
            )
        )

        if len(equivalence_classes(working, quasi_identifiers)) < classes_before:
            stalled.discard(target_column)
        else:
            stalled.add(target_column)

    suppressed = _suppress_residual_rows(
        working, quasi_identifiers, k_target, steps,
        sensitive=_sensitive_for(df, sensitive_column), l_target=l_target,
    )

    # Generalization is only worth its utility cost if it actually bought some
    # k. If the loop ran out of moves without improving on the original — and
    # suppression could not rescue it either — hand back the untouched data
    # rather than a blurred table that is no safer.
    if not suppressed and compute_k(working, quasi_identifiers) <= compute_k(
        original, quasi_identifiers
    ):
        sensitive = _sensitive_for(df, sensitive_column)
        gained_l = False
        if sensitive is not None and l_target > 1:
            gained_l = _min_distinct(working, quasi_identifiers, sensitive) > _min_distinct(
                original, quasi_identifiers, sensitive
            )
        if not gained_l:
            return original, [], []

    return working, steps, suppressed


def _sensitive_for(df: pd.DataFrame, sensitive_column: Optional[str]):
    """The sensitive column as a series aligned to the working frame, or None.

    Pulled from the *original* frame: generalization rewrites quasi-identifiers
    only, so the sensitive values never change — only which groups they land in.
    """
    if not sensitive_column or sensitive_column not in df.columns:
        return None
    return df[sensitive_column].astype("string").fillna("*").str.strip()


def _residual_row_indexes(
    working: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    k_target: int,
    sensitive=None,
    l_target: int = 1,
) -> List[int]:
    """Row positions in a class that is below k, or below l when asked."""
    residual = {r.row_index for r in risky_rows(working, quasi_identifiers, k_target)}

    if sensitive is not None and l_target > 1:
        for cls in equivalence_classes(working, quasi_identifiers):
            if sensitive.loc[cls.row_indexes].nunique() < l_target:
                residual.update(cls.row_indexes)

    return sorted(residual)


def _pick_next_column(
    working: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    levels: dict,
    strategies: dict,
    stalled: set = frozenset(),
) -> Optional[str]:
    """The still-widenable column contributing the most re-identification risk.

    Columns that stalled on their last widening are considered only once every
    other column has been exhausted.
    """
    candidates = [
        col for col in quasi_identifiers if levels[col] < strategies[col].max_level
    ]
    if not candidates:
        return None

    preferred = [col for col in candidates if col not in stalled]
    if not preferred:
        return None

    ranked = rank_column_risk(working, quasi_identifiers)
    for column_risk in ranked:
        if column_risk.column in preferred:
            return column_risk.column
    return preferred[0]


def _suppress_residual_rows(
    working: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    k_target: int,
    steps: List[GeneralizationStep],
    sensitive=None,
    l_target: int = 1,
) -> List[int]:
    """Record suppression: blank the quasi-identifiers of the leftover outliers.

    Once widening stops paying, the rows still below the target are outliers
    that no amount of banding will merge into a large enough group. Their
    quasi-identifiers are blanked and they are withheld from the release, which
    is cheaper than blurring the whole table to hide a handful of rows.

    Returns the positions of the suppressed rows.
    """
    indexes = _residual_row_indexes(
        working, quasi_identifiers, k_target, sensitive=sensitive, l_target=l_target
    )
    if not indexes:
        return []

    # Suppression only helps if something releasable is left afterwards. When
    # every row is still below the target — a table smaller than k_target, say —
    # blanking them all would "reach" the target by emptying the dataset. Leave
    # the data alone and let the report say the target is unreachable.
    if len(indexes) >= len(working):
        return []

    changed_per_column = {}
    for col in quasi_identifiers:
        before = working.loc[indexes, col]
        changed_per_column[col] = int((before != SUPPRESSED).sum())
        working.loc[indexes, col] = SUPPRESSED

    for col in quasi_identifiers:
        if changed_per_column[col]:
            steps.append(
                GeneralizationStep(
                    column=col,
                    strategy="suppress",
                    level=99,
                    detail=f"suppressed on {len(indexes)} withheld row(s)",
                    values_changed=changed_per_column[col],
                )
            )

    return indexes


def _min_distinct(frame: pd.DataFrame, quasi_identifiers: Sequence[str], sensitive) -> int:
    """Fewest distinct sensitive values across the frame's equivalence classes."""
    classes = equivalence_classes(frame, quasi_identifiers)
    if not classes:
        return 0
    return min(int(sensitive.loc[c.row_indexes].nunique()) for c in classes)


def generalize_until_k(
    df: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    k_target: int,
    max_iterations: int = 40,
    suppression_ratio: float = DEFAULT_SUPPRESSION_RATIO,
) -> Tuple[pd.DataFrame, List[GeneralizationStep], List[int]]:
    """Widen quasi-identifiers until every equivalence class reaches ``k_target``.

    Unchanged k-anonymity behaviour: no sensitive attribute is considered.
    Returns ``(generalized_frame, steps, suppressed_row_indexes)``.
    """
    return _generalize(
        df, quasi_identifiers, k_target,
        max_iterations=max_iterations,
        suppression_ratio=suppression_ratio,
    )


def generalize_until_k_and_l(
    df: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    k_target: int,
    sensitive_column: str,
    l_target: int = 2,
    max_iterations: int = 40,
    suppression_ratio: float = DEFAULT_SUPPRESSION_RATIO,
) -> Tuple[pd.DataFrame, List[GeneralizationStep], List[int]]:
    """Widen until every class reaches ``k_target`` *and* ``l_target``.

    Uses the same widening mechanism and the same suppression fallback as the
    k-only path; the only difference is that a class counts as unsatisfied when
    it is too small **or** too homogeneous in the sensitive attribute.

    Merging classes is what buys diversity: two homogeneous groups with
    different values become one group with two. Where no widening can help —
    everyone sharing a value — the rows fall through to suppression, exactly as
    k-anonymity outliers do.
    """
    return _generalize(
        df, quasi_identifiers, k_target,
        max_iterations=max_iterations,
        suppression_ratio=suppression_ratio,
        sensitive_column=sensitive_column,
        l_target=l_target,
    )
