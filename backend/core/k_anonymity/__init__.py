"""Residual-risk (k-anonymity) auditing for already-masked tabular data.

Runs after masking. It does not touch the regex or Gemini detection logic — it
reads the masked table, measures how identifiable rows still are, generalizes
the quasi-identifiers until every equivalence class reaches the target k, and
reports the before/after picture.
"""

from core.k_anonymity.audit import (
    DEFAULT_K_TARGET,
    audit_bytes,
    audit_dataframe,
    audit_file,
)
from core.k_anonymity.diversity import (
    DEFAULT_L_TARGET,
    GroupDiversity,
    SensitiveColumnMissing,
    compute_l,
    diversity_summary,
    failing_groups,
    group_diversity,
    is_l_achievable,
    rows_failing_diversity,
)
from core.k_anonymity.generalization import (
    generalize_until_k,
    generalize_until_k_and_l,
)
from core.k_anonymity.grouping import (
    compute_k,
    equivalence_classes,
    rank_column_risk,
    risky_rows,
)
from core.k_anonymity.models import (
    ColumnRisk,
    GeneralizationStep,
    KAnonymityReport,
    RiskyRow,
)
from core.k_anonymity.quasi_identifiers import detect_quasi_identifiers
from core.k_anonymity.tabular import (
    SUPPORTED_EXTENSIONS,
    UnsupportedTabularFormat,
    load_table,
    load_table_from_bytes,
)

__all__ = [
    "audit_dataframe",
    "audit_file",
    "audit_bytes",
    "DEFAULT_K_TARGET",
    "compute_k",
    "equivalence_classes",
    "risky_rows",
    "rank_column_risk",
    "generalize_until_k",
    "generalize_until_k_and_l",
    "compute_l",
    "group_diversity",
    "failing_groups",
    "rows_failing_diversity",
    "diversity_summary",
    "is_l_achievable",
    "GroupDiversity",
    "SensitiveColumnMissing",
    "DEFAULT_L_TARGET",
    "detect_quasi_identifiers",
    "KAnonymityReport",
    "RiskyRow",
    "ColumnRisk",
    "GeneralizationStep",
    "load_table",
    "load_table_from_bytes",
    "SUPPORTED_EXTENSIONS",
    "UnsupportedTabularFormat",
]
