# PII Sanitizer

Detects and masks Indian PII in documents and datasets, masks differently depending on who will receive the file, then audits whether the masked data can still single people out (k-anonymity and l-diversity).

![Side-by-side view of sample.csv before and after sanitization](docs/screenshot.png)

<sub>Synthetic <code>sample_data/sample.csv</code>, General module, regex-only mode (no Gemini key), so names are left for the Gemini pass.</sub>

## Key features

- **Hybrid detection.** 32 PII types found by regex and validators, including Aadhaar (with Verhoeff checksum), PAN, GSTIN, UPI, IFSC, voter ID, passport, cards, phones, emails, IPs and GPS. An optional Google Gemini pass catches names and addresses. Every file gets a 0–100 risk score.
- **6 purpose-based masking modules.** General, Medical Staff, HR, Legal, Vendor and Research mask the same file differently for each recipient. No module ever keeps Aadhaar or PAN. Three modes: redact, mask or tokenize.
- **Residual-risk auditing.** After masking, it auto-detects quasi-identifiers (age, pincode, gender…) and measures k-anonymity and l-diversity. It then generalizes values (age bands, pincode prefixes) or suppresses outlier rows until the module's k target (3–20) is met, and reports the utility loss.
- **REST API.** FastAPI `/api/v1` endpoints for text, files and residual-risk audits. API keys are SHA-256-hashed and scoped per organisation and module, with rate limits, key rotation and an audit log. Swagger docs are at `/docs`.
- **Web app.** React dashboard with admin and user roles, a side-by-side original vs. sanitized viewer, and an audit log.
- **Tested.** 382 backend tests (pytest) and 40 frontend tests (Jest).
- **Formats:** PDF, DOCX, DOC, CSV, SQL, TXT, JSON, XLSX, XLS.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, Uvicorn, SQLite, pandas, PyMuPDF, python-docx, openpyxl, PyJWT, bcrypt |
| AI (optional) | Google Gemini |
| Frontend | React 19, React Router, Tailwind CSS, Recharts, Axios |
| Testing | pytest, Jest, React Testing Library |

## How to run

Start the backend first. On its first run it issues the frontend's API key into `frontend/.env.local`.

```bash
# Backend: http://localhost:8000 (API docs at /docs)
cd backend
python -m venv venv
venv\Scripts\activate            # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env             # then set the variables below
uvicorn main:app --reload --port 8000

# Frontend, in a second terminal: http://localhost:3000
cd frontend
npm install
npm start
```

| Variable (`backend/.env`) | Required | Purpose |
|---|---|---|
| `SECRET_KEY` | Yes | JWT signing key; the server won't start without it. Generate one with `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `GEMINI_API_KEY` | No | Enables name and address detection. Without it, detection is regex-only. |
| `DEMO_MODE=true` | For the demo | Creates the logins `admin` / `admin123` and `user` / `user123`. Local use only. |

Try it with the synthetic files in [`sample_data/`](sample_data/). Run the tests with `python -m pytest` in `backend/` and `npm test -- --watchAll=false` in `frontend/`.

## Limitations

- **Name and address detection depends on Gemini**, which means sending document text to Google's API. Without a key, names and addresses are not masked.
- **Detection uses patterns and validators**, and it has only been tested on a synthetic corpus. It doesn't use CSV column headers as context, so a value that fails validation (for example, an invalid Aadhaar checksum) in a bare cell is missed.
- **The residual-risk audit is only as good as the quasi-identifiers it finds or is given.** A missed column, or linkage with outside data, can still re-identify people.
- **It's a prototype.** It uses SQLite and keeps rate limits in memory, and there's no user-management UI: accounts come from demo seeding.

## License

[MIT](LICENSE)
