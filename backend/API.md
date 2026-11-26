# PII Sanitizer API

API-first delivery for the PII sanitizer. All detection, masking and risk logic
lives in the framework-free `core/` package; `api/` only handles HTTP,
authentication, rate limiting, jobs and auditing.

Interactive docs: **http://localhost:8000/docs** (Swagger UI), `/redoc`,
`/openapi.json`.

---

## Layout

```
backend/
  core/                     # no FastAPI/Flask imports anywhere in here
    sanitizer.py            # sanitize(input, purpose, mode) -> SanitizeResult
    types.py                # SanitizeResult, Finding, RiskScore
    detection/
      regex_engine.py       # the 32 regex patterns + detect_regex/detect_all
      ai_detector.py        # one Gemini call per file for names/addresses
      risk.py               # RISK_WEIGHTS + calculate_risk_score
    masking/
      strategies.py         # redact / mask / tokenize
      purposes.py           # the 6 purpose modules + their min k targets
    files/processors.py     # PDF, DOCX, CSV, XLSX, JSON, SQL, TXT
    k_anonymity/            # NEW — residual-risk audit, runs after masking
      grouping.py           # equivalence classes, compute_k, column risk
      generalization.py     # banding / prefix truncation / suppression
      quasi_identifiers.py  # auto-detection of QI columns
      tabular.py            # CSV / XLSX / SQL loading
      audit.py              # audit_dataframe / audit_file / audit_bytes
  api/
    app.py                  # standalone API app
    deps.py                 # verify_api_key
    keys.py, store.py       # key issuing + SQLite storage
    ratelimit.py, audit.py  # per-key limiter, structured audit log
    routers/                # one module per endpoint group
  detector.py               # shim -> core.detection  (old imports still work)
  masker.py                 # shim -> core.masking
  file_processor.py         # shim -> core.files.processors
  main.py                   # the bundled app; also mounts the v1 routers
```

`core` has no web-framework dependency — a test enforces this
(`tests/test_core_parity.py::test_core_imports_no_web_framework`).

## Running

```bash
cd backend
venv/Scripts/python -m uvicorn main:app --reload --port 8000   # app + v1 API
venv/Scripts/python -m uvicorn api.app:app --port 8000         # v1 API alone
```

On first start the server mints an internal key for the bundled frontend and
writes it to `backend/.internal_api_key` and `frontend/.env.local`. Restart the
React dev server to pick it up.

## Authentication

```
Authorization: Bearer pii_sk_test_...      # or pii_sk_live_...
```

Only a SHA-256 hash of each key is stored — the raw key is shown once, at
creation or rotation, and cannot be recovered. Each key record carries an
`org_id`, its allowed purpose modules, a rate-limit tier and an
active/revoked status.

`verify_api_key` rejects:

| Condition | Status |
|---|---|
| missing, malformed, unknown or revoked key | **401** |
| purpose module the key is not scoped for | **403** |
| over the tier's rolling-minute budget | **429** (with `Retry-After`) |

Tiers: `free` 10/min · `standard` 60/min · `pro` 300/min · `internal` 1000/min.

### Managing keys

```bash
venv/Scripts/python scripts/manage_keys.py create --org acme --modules medical,research --env live
venv/Scripts/python scripts/manage_keys.py list
venv/Scripts/python scripts/manage_keys.py rotate key_abc123
venv/Scripts/python scripts/manage_keys.py revoke key_abc123
```

## Purpose modules

Each module declares which PII types it may keep in the clear (unchanged from
the original masker) and the minimum k-anonymity it accepts for a tabular
release.

| Module | Keeps in the clear | Minimum k |
|---|---|---|
| `general` | department, designation, employee id | 10 |
| `medical` | name, blood group, MRN, patient id, diagnosis, salary | 5 |
| `hr` | name, salary, department, employee id, designation | 5 |
| `legal` | name, address, DOB, passport | 3 |
| `vendor` | phone | 20 |
| `research` | blood group, MRN, diagnosis, GPS, age | 5 |

A key's `allowed_modules` decides which of these it may call.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/sanitize/text` | mask PII in text |
| POST | `/api/v1/sanitize/file` | mask PII in a file, optionally audit residual risk |
| POST | `/api/v1/audit/residual-risk` | k-anonymity audit of already-masked tabular data |
| GET | `/api/v1/jobs/{job_id}` | job status and summary |
| GET | `/api/v1/modules` | modules, k targets, this key's scope |
| GET | `/api/v1/audit-log` | this org's audit trail |
| POST | `/api/v1/keys/rotate` | revoke a key, issue its replacement |

### POST /api/v1/sanitize/text

```bash
curl -X POST http://localhost:8000/api/v1/sanitize/text \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"text":"PAN ABCDE1234F, mail rahul@example.com","purpose":"general","mode":"mask"}'
```

```json
{
  "job_id": "job_3264f93f97824213",
  "status": "done",
  "pii_count": 2,
  "entity_types": ["EMAIL", "PAN"],
  "entity_counts": {"PAN": 1, "EMAIL": 1},
  "risk": {"score": 30, "level": "LOW"},
  "sanitized_text": "PAN XXXXX1234X, mail ****@example.com"
}
```

Modes: `redact` · `mask` · `tokenize`.

### POST /api/v1/sanitize/file

Multipart: `file`, `purpose`, `mode`, `run_residual_risk`, `k_target`,
`library_username` (optional — also index the result in the bundled app's file
library so it appears in the dashboard listing).

### POST /api/v1/audit/residual-risk

Either multipart (`file`, `purpose`, `quasi_identifiers`, `k_target`,
`generalize`) or JSON with rows inline:

```bash
curl -X POST http://localhost:8000/api/v1/audit/residual-risk \
  -H "Authorization: Bearer $KEY" -F "file=@masked.csv" -F "purpose=research"
```

```json
{
  "purpose": "research",
  "k_target": 5,
  "module_min_k": 5,
  "meets_module_threshold": true,
  "report": {
    "quasi_identifiers": ["age", "pincode", "gender", "blood_group"],
    "quasi_identifier_source": "auto-detected",
    "before": {"k": 1, "unique_rows": 1, "rows_below_target": 13,
               "flagged_rows": [{"row_index": 12, "group_size": 1}]},
    "after":  {"k": 6, "unique_rows": 0, "rows_below_target": 0, "flagged_rows": []},
    "generalization_steps": [
      {"column": "age", "strategy": "numeric_band", "level": 1,
       "detail": "5-unit bands", "values_changed": 13}
    ],
    "columns_generalized": ["age"],
    "columns_suppressed": ["age", "blood_group", "gender"],
    "column_risk": [{"column": "age", "distinct_values": 4,
                     "cardinality_ratio": 0.3077, "k_without_column": 6,
                     "risk_contribution": 5}],
    "values_changed": 16, "total_values": 52, "utility_loss": 0.3077,
    "suppressed_rows": 1, "target_met": true
  }
}
```

Flagged rows are reported as **positions and group sizes only** — never
contents.

## Residual risk: what it does

Masking removes direct identifiers. It does not stop *age + pincode + gender*
from identifying one person. This module runs after masking, on tabular data
(CSV / XLSX / SQL exports), and never touches the regex or Gemini masking logic.

1. **Quasi-identifiers** — passed explicitly, or auto-detected as columns that
   are not direct identifiers and have low-to-moderate cardinality.
2. **Equivalence classes** — rows grouped by their combination of QI values
   (`pandas.groupby`); **k = the size of the smallest group**.
3. **Flagging** — every row in a group below `k_target` (default 5), plus a
   per-column ranking of what is driving the risk (how much k would rise if
   that column were dropped).
4. **Generalization** — numeric columns are bucketed into ranges (age → 5-year
   bands, doubling each level); pincode/location columns are truncated to a
   shorter prefix (6 digits → `380***` → `38****` → `3*****`). The loop widens
   whichever column contributes most risk, skipping columns whose last widening
   merged nothing.
5. **Suppression** — once the rows still below the target fall under the
   suppression limit (5% of rows, at least 1), the remaining outliers are
   withheld rather than blurring the whole table to hide a handful of rows.
   Final k is measured over what actually ships.
6. **Report** — original k, final k, flagged rows, columns generalized and by
   how much, values changed and the resulting utility loss.

## Audit logging

Every request writes one structured row: `key_id`, `org_id`, timestamp,
endpoint, purpose module, entity types and counts, risk score and level, and —
for residual-risk calls — `k_before` / `k_after` / `k_target` /
`rows_flagged`.

**PII values are never logged**, and neither are flagged row contents. The
audit writer drops any field named `value`, `text`, `rows`, `flagged_rows`,
`content` and similar before serializing.

## Tests

```bash
cd backend
venv/Scripts/python -m pytest
```

The suite covers the key store and auth (401/403/429), the k-anonymity module
(including a known k=1 dataset and generalization raising k to target), the
residual-risk endpoint and module thresholds, the docs, and parity checks that
the extraction into `core/` did not change detection or masking behaviour.
