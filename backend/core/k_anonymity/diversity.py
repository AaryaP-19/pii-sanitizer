"""Distinct l-diversity (Machanavajjhala et al., 2007).

k-anonymity guarantees that a row cannot be singled out: every combination of
quasi-identifiers is shared by at least k people. It says nothing about what
those k people have in common. If all five rows in a group carry the same
diagnosis, knowing someone's age and pincode still reveals their diagnosis —
the group hides *who*, not *what*.

l-diversity closes that gap by requiring each equivalence class to contain at
least ``l`` well-represented values of a designated sensitive attribute. This
module implements the **distinct** variant: count the distinct sensitive values
per group and require at least ``l``.

The sensitive column is always supplied by the caller. Guessing which column
holds the sensitive attribute would be a privacy decision made on the user's
behalf, and getting it wrong either flags nothing or flags the wrong thing.

Equivalence classes come from :mod:`core.k_anonymity.grouping` unchanged — this
module measures them, it does not redefine them.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

import pandas as pd

from .grouping import equivalence_classes

#: Minimum l that makes the property mean anything: a group with two distinct
#: sensitive values discloses less than a group with one.
#:
#: There is no canonical default in the literature — Machanavajjhala et al.
#: treat l as a parameter chosen per release, because the right value depends on
#: the size of the sensitive attribute's domain and on how damaging disclosure
#: would be. 2 is the floor at which the property stops being vacuous, not a
#: recommendation. Callers releasing anything sensitive should set it
#: deliberately.
DEFAULT_L_TARGET = 2


@dataclass
class GroupDiversity:
    """Sensitive-value diversity within one equivalence class.

    Carries counts and row positions only — never the sensitive values
    themselves, which are exactly what the audit exists to protect.
    """

    group_index: int
    size: int
    distinct_sensitive: int
    row_indexes: List[int] = field(default_factory=list)
    l_target: int = DEFAULT_L_TARGET

    @property
    def compliant(self) -> bool:
        return self.distinct_sensitive >= self.l_target

    @property
    def is_homogeneous(self) -> bool:
        """Every row in the group shares one sensitive value — full disclosure."""
        return self.distinct_sensitive <= 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "group_index": self.group_index,
            "size": self.size,
            "distinct_sensitive": self.distinct_sensitive,
            "compliant": self.compliant,
            "homogeneous": self.is_homogeneous,
            "rows": len(self.row_indexes),
        }


class SensitiveColumnMissing(ValueError):
    """The named sensitive attribute is not a column in the table."""


def _sensitive_series(df: pd.DataFrame, sensitive_column: str) -> pd.Series:
    if sensitive_column not in df.columns:
        raise SensitiveColumnMissing(
            f"Sensitive column '{sensitive_column}' not found in the file. "
            f"Available columns: {', '.join(str(c) for c in df.columns)}"
        )
    return df[sensitive_column].astype("string").fillna("*").str.strip()


def global_distinct_values(df: pd.DataFrame, sensitive_column: str) -> int:
    """How many distinct sensitive values exist in the whole table."""
    if df.empty:
        return 0
    return int(_sensitive_series(df, sensitive_column).nunique())


def is_l_achievable(df: pd.DataFrame, sensitive_column: str, l_target: int) -> bool:
    """Whether ``l_target`` is reachable at all for this table.

    A group cannot contain more distinct values than the table does. When the
    whole column holds fewer than ``l_target`` distinct values, no amount of
    generalization or suppression can succeed — the release is unfixable by
    design and should be reported as such rather than looped over.
    """
    if df.empty:
        return False
    return global_distinct_values(df, sensitive_column) >= l_target


def group_diversity(
    df: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    sensitive_column: str,
    l_target: int = DEFAULT_L_TARGET,
) -> List[GroupDiversity]:
    """Distinct sensitive-value counts for every equivalence class."""
    if df.empty or not quasi_identifiers:
        return []

    sensitive = _sensitive_series(df, sensitive_column)
    results: List[GroupDiversity] = []

    for index, cls in enumerate(equivalence_classes(df, quasi_identifiers)):
        values = sensitive.loc[cls.row_indexes]
        results.append(
            GroupDiversity(
                group_index=index,
                size=cls.size,
                distinct_sensitive=int(values.nunique()),
                row_indexes=list(cls.row_indexes),
                l_target=l_target,
            )
        )
    return results


def compute_l(
    df: pd.DataFrame, quasi_identifiers: Sequence[str], sensitive_column: str
) -> int:
    """l for the dataset: the fewest distinct sensitive values in any group.

    Mirrors ``compute_k``: an empty table or an empty quasi-identifier list has
    no groups to measure, so the whole table is one bucket.
    """
    if df.empty:
        return 0
    if not quasi_identifiers:
        return global_distinct_values(df, sensitive_column)

    groups = group_diversity(df, quasi_identifiers, sensitive_column)
    if not groups:
        return 0
    return min(group.distinct_sensitive for group in groups)


def failing_groups(
    df: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    sensitive_column: str,
    l_target: int = DEFAULT_L_TARGET,
) -> List[GroupDiversity]:
    """Equivalence classes with fewer than ``l_target`` distinct values."""
    return [
        group
        for group in group_diversity(df, quasi_identifiers, sensitive_column, l_target)
        if not group.compliant
    ]


def rows_failing_diversity(
    df: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    sensitive_column: str,
    l_target: int = DEFAULT_L_TARGET,
) -> List[int]:
    """Row positions sitting in a group that fails l-diversity."""
    rows: List[int] = []
    for group in failing_groups(df, quasi_identifiers, sensitive_column, l_target):
        rows.extend(group.row_indexes)
    return sorted(set(rows))


def diversity_summary(
    df: pd.DataFrame,
    quasi_identifiers: Sequence[str],
    sensitive_column: str,
    l_target: int = DEFAULT_L_TARGET,
) -> Dict[str, Any]:
    """A compact, value-free summary of the diversity picture."""
    groups = group_diversity(df, quasi_identifiers, sensitive_column, l_target)
    failing = [g for g in groups if not g.compliant]
    homogeneous = [g for g in groups if g.is_homogeneous]

    return {
        "l": min((g.distinct_sensitive for g in groups), default=0),
        "l_target": l_target,
        "groups": len(groups),
        "groups_failing": len(failing),
        "groups_homogeneous": len(homogeneous),
        "rows_failing": sum(len(g.row_indexes) for g in failing),
        "global_distinct_values": global_distinct_values(df, sensitive_column)
        if not df.empty
        else 0,
        "group_detail": [g.to_dict() for g in groups],
    }
