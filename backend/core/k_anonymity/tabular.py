"""Loading tabular data for the residual-risk audit.

Handles the formats the sanitizer already produces for tables: CSV, XLSX/XLS
and SQL exports (``INSERT INTO ... VALUES (...)``). Everything is read as
strings — the audit groups on values, it never does arithmetic on them.
"""

import io
import os
import re
from typing import Dict, List, Optional, Tuple

import pandas as pd

SUPPORTED_EXTENSIONS = (".csv", ".xlsx", ".xls", ".sql", ".tsv")

_INSERT_RE = re.compile(
    r"INSERT\s+INTO\s+[`\"\[]?(?P<table>[A-Za-z0-9_\.]+)[`\"\]]?\s*"
    r"(?:\((?P<columns>[^)]*)\))?\s*VALUES\s*(?P<values>.+?);",
    re.IGNORECASE | re.DOTALL,
)


class UnsupportedTabularFormat(ValueError):
    """Raised when a file is not one of the supported tabular formats."""


def _split_sql_tuple(raw: str) -> List[str]:
    """Split one ``(a, 'b, c', 3)`` tuple body into its values."""
    values: List[str] = []
    current: List[str] = []
    quote: Optional[str] = None
    escaped = False

    for ch in raw:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            current.append(ch)
            continue
        if quote:
            if ch == quote:
                quote = None
            else:
                current.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == ",":
            values.append("".join(current).strip())
            current = []
            continue
        current.append(ch)

    values.append("".join(current).strip())
    return values


def _iter_sql_tuples(values_clause: str):
    """Yield each ``(...)`` tuple body from a VALUES clause."""
    depth = 0
    quote: Optional[str] = None
    current: List[str] = []

    for ch in values_clause:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            current.append(ch)
            continue
        if ch == "(":
            depth += 1
            if depth == 1:
                current = []
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                yield "".join(current)
                current = []
                continue
        if depth >= 1:
            current.append(ch)


def load_sql(text: str) -> pd.DataFrame:
    """Build a dataframe from the INSERT statements in a SQL export.

    Rows from every table in the file are stacked; when a statement lists no
    column names, positional ``col_1 ... col_n`` headers are used.
    """
    rows: List[Dict[str, str]] = []
    columns: List[str] = []

    for match in _INSERT_RE.finditer(text):
        raw_columns = match.group("columns")
        if raw_columns:
            columns = [c.strip().strip('`"[]') for c in raw_columns.split(",")]

        for tuple_body in _iter_sql_tuples(match.group("values")):
            values = _split_sql_tuple(tuple_body)
            if not columns or len(columns) != len(values):
                headers = [f"col_{i + 1}" for i in range(len(values))]
            else:
                headers = columns
            rows.append(dict(zip(headers, values)))

    if not rows:
        raise UnsupportedTabularFormat(
            "No INSERT ... VALUES statements found in the SQL file."
        )

    return pd.DataFrame(rows).astype("string").fillna("")


def load_table(path: str, filename: Optional[str] = None) -> Tuple[pd.DataFrame, str]:
    """Load a tabular file into a string dataframe.

    Returns ``(dataframe, file_type)``.
    """
    name = filename or os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()

    if ext in (".csv", ".tsv"):
        sep = "\t" if ext == ".tsv" else ","
        df = pd.read_csv(path, dtype=str, keep_default_na=False, sep=sep)
        return df, ext.lstrip(".").upper()

    if ext in (".xlsx", ".xls"):
        sheets = pd.read_excel(path, sheet_name=None, dtype=str)
        if not sheets:
            raise UnsupportedTabularFormat("The workbook contains no sheets.")
        # The audit runs on one table; the first sheet is the released table.
        # Any further sheets go unaudited — see unaudited_sheet_names().
        first = next(iter(sheets.values())).fillna("")
        return first, "EXCEL"

    if ext == ".sql":
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return load_sql(handle.read()), "SQL"

    raise UnsupportedTabularFormat(
        f"Residual-risk auditing supports {', '.join(SUPPORTED_EXTENSIONS)} "
        f"files; got '{ext or name}'."
    )


def load_table_from_bytes(data: bytes, filename: str) -> Tuple[pd.DataFrame, str]:
    """Same as :func:`load_table` but for an in-memory upload."""
    ext = os.path.splitext(filename)[1].lower()

    if ext in (".csv", ".tsv"):
        sep = "\t" if ext == ".tsv" else ","
        df = pd.read_csv(io.BytesIO(data), dtype=str, keep_default_na=False, sep=sep)
        return df, ext.lstrip(".").upper()

    if ext in (".xlsx", ".xls"):
        sheets = pd.read_excel(io.BytesIO(data), sheet_name=None, dtype=str)
        if not sheets:
            raise UnsupportedTabularFormat("The workbook contains no sheets.")
        return next(iter(sheets.values())).fillna(""), "EXCEL"

    if ext == ".sql":
        return load_sql(data.decode("utf-8", errors="replace")), "SQL"

    raise UnsupportedTabularFormat(
        f"Residual-risk auditing supports {', '.join(SUPPORTED_EXTENSIONS)} "
        f"files; got '{ext or filename}'."
    )


def unaudited_sheet_names(source, filename: Optional[str] = None) -> List[str]:
    """Sheets in a workbook that the audit will not look at.

    Only the first sheet is audited, so a workbook whose sensitive table sits
    on sheet two would otherwise come back clean on the strength of a summary
    tab. Returning the skipped names lets the report say so out loud.

    ``source`` is a path or raw bytes. Never raises — a workbook that cannot be
    opened simply reports no extra sheets.
    """
    name = filename or (source if isinstance(source, str) else "")
    if os.path.splitext(name)[1].lower() not in (".xlsx", ".xls"):
        return []

    try:
        handle = io.BytesIO(source) if isinstance(source, (bytes, bytearray)) else source
        with pd.ExcelFile(handle) as workbook:
            return [str(s) for s in workbook.sheet_names[1:]]
    except Exception:
        return []
