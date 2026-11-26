"""Result types for the residual-risk (k-anonymity) audit."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class EquivalenceClassSummary:
    """One group of rows sharing the same quasi-identifier values.

    ``key`` is intentionally omitted from the serialized form — it holds the
    actual (possibly still-identifying) column values.
    """

    key: tuple
    size: int
    row_indexes: List[int] = field(default_factory=list)


@dataclass
class RiskyRow:
    """A row sitting in an equivalence class below the k target.

    Carries only the row's position and its group size — never the values.
    """

    row_index: int
    group_size: int

    def to_dict(self) -> Dict[str, Any]:
        return {"row_index": self.row_index, "group_size": self.group_size}


@dataclass
class ColumnRisk:
    """How much a single quasi-identifier column drives re-identification."""

    column: str
    distinct_values: int
    cardinality_ratio: float
    # k of the dataset when this column alone is dropped: the bigger the jump
    # from the overall k, the more this column is driving the risk.
    k_without_column: int
    risk_contribution: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "column": self.column,
            "distinct_values": self.distinct_values,
            "cardinality_ratio": round(self.cardinality_ratio, 4),
            "k_without_column": self.k_without_column,
            "risk_contribution": self.risk_contribution,
        }


@dataclass
class GeneralizationStep:
    """A single widening applied to one column."""

    column: str
    strategy: str          # "numeric_band" | "prefix_truncate" | "suppress"
    level: int             # how many widenings deep
    detail: str            # e.g. "5-year bands" or "first 3 digits"
    values_changed: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "column": self.column,
            "strategy": self.strategy,
            "level": self.level,
            "detail": self.detail,
            "values_changed": self.values_changed,
        }


@dataclass
class KAnonymityReport:
    """Before/after residual-risk report for one file."""

    filename: str
    row_count: int
    quasi_identifiers: List[str]
    quasi_identifier_source: str      # "explicit" | "auto-detected"
    k_target: int

    original_k: int
    original_risky_rows: List[RiskyRow]
    original_unique_rows: int
    original_equivalence_classes: int

    final_k: int
    final_risky_rows: List[RiskyRow]
    final_unique_rows: int
    final_equivalence_classes: int

    generalization_steps: List[GeneralizationStep]
    column_risk: List[ColumnRisk]

    values_changed: int
    total_values: int
    target_met: bool
    suppressed_rows: int = 0
    notes: List[str] = field(default_factory=list)

    # ── l-diversity (only populated when a sensitive column was supplied) ──
    #: The attribute whose disclosure l-diversity protects against.
    sensitive_column: Optional[str] = None
    l_target: int = 0
    original_l: Optional[int] = None
    final_l: Optional[int] = None
    #: Equivalence classes below l_target, before and after.
    original_failing_groups: int = 0
    final_failing_groups: int = 0
    #: Classes in which every row shared one sensitive value (full disclosure).
    original_homogeneous_groups: int = 0
    #: Rows withheld specifically because no widening could diversify them.
    rows_suppressed_for_diversity: int = 0
    #: False when the column holds fewer than l_target distinct values in the
    #: whole table, so no generalization or suppression could ever succeed.
    l_achievable: Optional[bool] = None
    #: Per-group diversity counts (sizes and counts only, never values).
    group_diversity: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def l_diverse(self) -> bool:
        """Whether every released class met the diversity target."""
        if self.sensitive_column is None or self.final_l is None:
            return False
        return self.final_l >= self.l_target and self.final_failing_groups == 0

    @property
    def privacy_level(self) -> str:
        """What the release actually achieved, in one word.

        "k-anonymous" means no row can be singled out. "k-anonymous-and-
        l-diverse" additionally means the sensitive value cannot be inferred
        from membership of a group. The distinction matters: the first alone
        still leaks a diagnosis shared by everyone in a group.
        """
        if not self.target_met:
            return "none"
        if self.sensitive_column is None:
            return "k-anonymous"
        return "k-anonymous-and-l-diverse" if self.l_diverse else "k-anonymous-only"

    @property
    def utility_loss(self) -> float:
        """Fraction of quasi-identifier cells that were altered (0.0 - 1.0)."""
        if self.total_values == 0:
            return 0.0
        return self.values_changed / self.total_values

    def to_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "row_count": self.row_count,
            "quasi_identifiers": list(self.quasi_identifiers),
            "quasi_identifier_source": self.quasi_identifier_source,
            "k_target": self.k_target,
            "before": {
                "k": self.original_k,
                "unique_rows": self.original_unique_rows,
                "equivalence_classes": self.original_equivalence_classes,
                "rows_below_target": len(self.original_risky_rows),
                "flagged_rows": [r.to_dict() for r in self.original_risky_rows],
            },
            "after": {
                "k": self.final_k,
                "unique_rows": self.final_unique_rows,
                "equivalence_classes": self.final_equivalence_classes,
                "rows_below_target": len(self.final_risky_rows),
                "flagged_rows": [r.to_dict() for r in self.final_risky_rows],
            },
            "generalization_steps": [s.to_dict() for s in self.generalization_steps],
            # Columns actually widened, as distinct from ones that were only
            # blanked on the handful of withheld outlier rows.
            "columns_generalized": sorted(
                {s.column for s in self.generalization_steps if s.strategy != "suppress"}
            ),
            "columns_suppressed": sorted(
                {s.column for s in self.generalization_steps if s.strategy == "suppress"}
            ),
            "column_risk": [c.to_dict() for c in self.column_risk],
            "values_changed": self.values_changed,
            "total_values": self.total_values,
            "utility_loss": round(self.utility_loss, 4),
            "suppressed_rows": self.suppressed_rows,
            "target_met": self.target_met,
            "privacy_level": self.privacy_level,
            "diversity": self._diversity_dict(),
            "notes": list(self.notes),
        }

    def _diversity_dict(self) -> Optional[Dict[str, Any]]:
        """The l-diversity half of the report, or None if it was not run."""
        if self.sensitive_column is None:
            return None
        return {
            "sensitive_column": self.sensitive_column,
            "l_target": self.l_target,
            "before": {
                "l": self.original_l,
                "groups_failing": self.original_failing_groups,
                "groups_homogeneous": self.original_homogeneous_groups,
            },
            "after": {
                "l": self.final_l,
                "groups_failing": self.final_failing_groups,
            },
            "rows_suppressed_for_diversity": self.rows_suppressed_for_diversity,
            "achievable": self.l_achievable,
            "l_diverse": self.l_diverse,
            "group_detail": list(self.group_diversity),
        }


@dataclass
class ResidualRiskResult:
    """A report plus, optionally, the generalized dataframe it produced."""

    report: KAnonymityReport
    generalized_path: Optional[str] = None
