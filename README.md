# Northline Parcels — Claims AI

A full-stack, security-hardened parcel-claims triage system that combines **Gemini structured fact extraction** (for messy, Spanish, sarcastic, or adversarial customer text) with a **deterministic Python policy engine** (for exact calendar-day deadlines, payout caps, duplicate detection, Section 7 assessment ordering, and Finance controls), **fail-closed PII masking**, a **tamper-evident SQLite audit database**, and a **React 19 review dashboard**.

---

## 1. Project Overview

Northline Parcels needed to finish an abandoned AI claims pilot and produce auditable `APPROVE`, `DENY`, or `ESCALATE` decisions from free-text customer claims and shipment records.

### Core Design Principle: Where AI Earns Its Place
- **Where an LLM is used (`backend/fact_extractor.py`):** Reading unstructured customer descriptions that defeat keyword rules — Spanish text (`la caja llego aplastada...`), informal typos/slang (`recieved w/ big dent...`), sarcastic visible damage (`I would not say the box was perfect...`), concealed vs. visible packaging damage, subtle delivery conflicts (`photo shows a green door`), and prompt-injection attempts. The LLM **only extracts structured facts** (`ClaimFacts`) and **never** sees `customer_name`, `claimed_amount`, or historical outcomes.
- **Where deterministic Python is used (`backend/policy_rules.py`, `backend/run_pipeline.py`):** Calendar-day arithmetic, policy version cutoffs (v2 vs. v3 on 1 July 2026), duplicate shipment checks across history and open batches, weight/declared-value payout caps, Section 7 assessment order, and the temporary **$500 automatic payment cap** (Finance Memo, 14 September 2026).

```
  ┌─────────────────────────────────────────────────────────────────────┐
  │                        Frontend (frontend/)                         │
  │  React 19 + Vite · src/App.jsx · src/components/ · src/styles.css   │
  │  Plasmaone UI/UX · Inline SVG charts · HttpOnly cookie session      │
  └───────────────────────────────┬─────────────────────────────────────┘
                                  │ Same-Origin JSON / CSV (/api/*)
  ┌───────────────────────────────▼─────────────────────────────────────┐
  │                     Backend (backend/)                              │
  │  serve_dashboard.py  ──► Auth/RBAC · Rate Limiter · Brotli · Jobs   │
  │  infra.py            ──► Redis/TTL Cache · Circuit Breaker · P95    │
  │  run_pipeline.py     ──► CLI runner · Blank-row guard · CSV output  │
  │  pipeline.py         ──► Row validation · Fraud flags · Fail-closed │
  │  privacy.py          ──► PII masking + leak gate (0/205 leaks)      │
  │  fact_extractor.py   ──► Gemini LLM (facts only, timeout + breaker) │
  │  policy_rules.py     ──► Deterministic Section 7 policy engine      │
  │  security.py         ──► Argon2id · RBAC · Fernet · Injection guard │
  │  evaluate.py         ──► Baselines · Fisher test · Wilson CIs       │
  │  security_audit.py   ──► Key/PII/DB-chain/CVE verification          │
  └───────────────────────────────┬─────────────────────────────────────┘
                                  │ 100% Parameterized SQL (?)
  ┌───────────────────────────────▼─────────────────────────────────────┐
  │              Database (output/claims_audit.db - SQLite 3)           │
  │  users · claims_decisions · review_overrides · audit_events (SHA256)│
  └─────────────────────────────────────────────────────────────────────┘
```

---

## 2. Repository Structure

```text
Northline-Claims-AI/
├── backend/
│   ├── audit_db.py                # Parameterized SQLite 3 audit store, users, hash-chain & backups
│   ├── baseline.py                # Non-LLM keyword/regex baseline for evaluation comparisons
│   ├── evaluate.py                # Reproduces handler audit, baselines, Wilson CIs & PII benchmark
│   ├── fact_extractor.py          # GeminiClientWrapper + CircuitBreaker + timeout + 429 retry
│   ├── infra.py                    # Cache (Redis/TTL), CircuitBreaker, JobQueue, P95, AutoBackup
│   ├── inspect_data.py            # Quick CSV schema & missing-value inspector
│   ├── pipeline.py                # Single-claim orchestrator (validate → mask → extract → decide)
│   ├── policy_rules.py            # Deterministic Claims Policy v2/v3 + Finance Memo engine
│   ├── prepare_privacy_review.py  # Optional pre-review CSV generator for manual PII sign-off
│   ├── privacy.py                 # PII masker + fail-closed find_potential_pii() leak gate
│   ├── run_pipeline.py            # Single-command CLI: claims CSV → decisions CSV + audit DB
│   ├── security.py                # Input/upload/CSV guards, injection detection, RBAC, Fernet, logs
│   ├── security_audit.py          # Automated security check (.gitignore, keys, PII, DB chain, CVEs)
│   └── serve_dashboard.py         # Hardened HTTP server (serves React dist/ + /api/* endpoints)
├── data/
│   ├── claims_history.csv         # 140 closed historical claims (audited; not clean ground truth)
│   └── claims_open.csv            # 65 open claims awaiting decisions
├── docs/
│   ├── client_memo.md             # 1-page executive memo to Head of Claims
│   ├── decision_log.md            # 2-page log of policy/data conflicts, assumptions & next steps
│   ├── evaluation.md              # Full evaluation report (baselines, Fisher test, errors, PII)
│   ├── Northline_Claims_AI_Project_Report.pdf  # Complete consolidated PDF project report
│   └── security.md                # 7-domain security architecture & production requirements
├── frontend/
│   ├── dist/                      # Built production React bundle (served by serve_dashboard.py)
│   ├── src/
│   │   ├── components/
│   │   │   ├── AuthModal.jsx      # Sign In / Create Account modal
│   │   │   ├── AuthModal.jsx / Charts.jsx / ClaimDrawer.jsx
│   │   │   ├── Charts.jsx         # Inline SVG DonutChart and BarList components
│   │   │   └── ClaimDrawer.jsx    # Slide-over claim details, 7-step rule trace & review notes
│   │   ├── App.jsx                # Main React application (4 plain-language views)
│   │   ├── main.jsx               # React 19 entry point
│   │   ├── styles.css             # Plasmaone-inspired theme (#eaeae7, #101010, #7cc9b0)
│   │   └── utils.jsx              # Currency/percentage formatters, CSV guard, OutcomeBadge
│   ├── index.html                 # Vite HTML entry
│   ├── package.json               # React 19 + Vite dependencies
│   └── vite.config.js             # Vite build config + /api proxy to :8000
├── output/
│   ├── audit_log.json             # PII-free structured extraction & decision audit log (65 claims)
│   ├── claims_audit.db            # SQLite 3 audit database (4 tables, WAL mode)
│   ├── decisions.csv              # Final open-claim decisions (required 5 columns)
│   ├── evaluation_report.json     # Machine-readable evaluation metrics
│   ├── history_policy_audit.csv   # All 25 historical policy discrepancies
│   ├── privacy_review.csv         # Pre-masked claim descriptions for optional human review
│   ├── security.log               # Secret-redacted JSONL security event log
│   └── security_scan_report.json  # Latest security_audit.py output
├── tests/
│   ├── test_policy_and_privacy.py # 14 tests: v2/v3 rules, Finance cap, duplicates, blank CSV rows, PII
│   └── test_security.py           # 15 tests: Argon2id, RBAC, SQLi, CSVi, breaker, jobs, P95, CORS
├── .env.example                   # Environment template (copy to .env; never commit .env)
├── .gitignore                     # Ignores .env, venv/, frontend/node_modules/, __pycache__/
├── README.md                      # This file
└── requirements.txt               # Python dependencies
```

---

## 3. Prerequisites & Setup

- **Python:** 3.11+ (tested on 3.12)
- **Node.js & npm:** 18+ (only needed if modifying and rebuilding `frontend/src/`)

### Install Backend & Build Frontend

```powershell
cd Northline-Claims-AI

# 1. Python environment
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Environment configuration
Copy-Item .env.example .env

# 3. Frontend (optional — frontend/dist/ is already pre-built)
cd frontend
npm install
npm run build
cd ..
```

### Environment Variables (`.env`)

| Variable | Required | Description |
|---|---|---|
| `GEMINI_API_KEY` | Yes (for `gemini` mode) | Google Gemini API key. Never committed (`.gitignore`). |
| `GEMINI_MODEL` | No | Default `gemini-2.5-flash` (pilot verified with `gemini-3.5-flash-lite`). |
| `DASHBOARD_AUTH_REQUIRED` | No | `true` (default) or `false`. |
| `NORTHLINE_ADMIN_USER` / `NORTHLINE_ADMIN_PASSWORD` | No | Admin credentials. If password is empty, a random one-time password prints at startup. |
| `NORTHLINE_HANDLER_USER` / `NORTHLINE_HANDLER_PASSWORD` | No | Handler credentials. If password is empty, a random one-time password prints at startup. |
| `NORTHLINE_API_TOKEN` | No | Optional Bearer token for scripted admin API calls. |
| `ALLOWED_ORIGINS` | No | Comma-separated CORS allowlist (empty = same-origin only). |
| `AUDIT_ENCRYPTION_KEY` | No | Fernet key or `>=16`-char passphrase for encrypted SQLite backups. |

> **Data Protection note:** Production deployment requires a **paid, zero-training** Gemini API agreement per the Data Protection Lead's note (2 Nov 2026).

---

## 4. Running the Project

### Option A — Full-Stack Dashboard (Backend + Built React Frontend)

```powershell
cd Northline-Claims-AI
.\venv\Scripts\python.exe backend\serve_dashboard.py --open
```

- Opens **`http://127.0.0.1:8765`** (use `--port 8000` if you prefer port 8000).
- Use **Create account** on the 3D motion home/login screen to register a new `handler` account, or sign in with the credentials printed in the terminal / set in `.env`.
- Pass `--no-auth` for a local demo without login: `.\venv\Scripts\python.exe backend\serve_dashboard.py --no-auth --open`.

### Option B — React Dev Server with Live Reload (2 Terminals)

```powershell
# Terminal 1: Python backend API on :8000
.\venv\Scripts\python.exe backend\serve_dashboard.py

# Terminal 2: Vite React dev server on :5173 (proxies /api -> :8000)
cd frontend
npm run dev
```

### Option C — Single-Command Claims Pipeline (CLI)

```powershell
# Default: data/claims_open.csv -> output/decisions.csv
.\venv\Scripts\python.exe backend\run_pipeline.py --input data\claims_open.csv --output output\decisions.csv --delay 4.1

# Any unseen CSV in the same format
.\venv\Scripts\python.exe backend\run_pipeline.py --input path\to\unseen.csv --output path\to\decisions.csv --history data\claims_history.csv --audit-log output\unseen_audit.json --delay 4.1

# Instant offline keyword baseline (no API calls)
.\venv\Scripts\python.exe backend\run_pipeline.py --input data\claims_open.csv --output output\decisions_keyword.csv --mode keyword
```

- Omit `--delay 4.1` on paid/higher-RPM Gemini tiers (adaptive HTTP 429 backoff is built in).
- Add `--privacy-review output/privacy_review.csv` to enforce manual pre-review sign-off before LLM calls.

---

## 5. Frontend (`frontend/`)

Built with **React 19 + Vite** (`frontend/src/`), compiled to `frontend/dist/`, and styled with a **Plasmaone-inspired editorial UI/UX** (`#eaeae7` warm stone canvas, `#101010` / `#080808` matte-black sidebar and primary actions, `#7cc9b0` mint-teal accents, high-contrast typography, and icon+label badges).

### Views
1. **Summary (`overview`):** Plain-language headline explaining why 95% automation isn't lawful under current rules, 4 summary tiles (`Ready to Pay`, `Needs a Person`, `Declined`, `Handled Automatically`), SVG donut chart, pause-reason bars, **Automatic vs. 95% Goal** meter, and past staff comparison bars.
2. **Open Claims (`queue`):** Searchable, filterable, sortable table defaulting to **Needs a Person first**. Clicking any row opens `ClaimDrawer.jsx` showing the PII-masked customer text, 7-step rule trace, extracted AI facts, warning flags, and DB-persisted review notes/overrides.
3. **Past Mistakes (`history`):** Visualizes all 25 policy breaks in `claims_history.csv` (`HND-07` approved 59/59 claims; `$9,179` total error/overpayment impact).
4. **Check a New File (`sandbox`):** 3-step CSV uploader/paster (`.csv`, `≤ 2 MB`, UTF-8, `≤ 5,000` rows; automatically drops trailing blank/comma-only Excel rows) with background job progress (`Checking claim X of Y...`), results donut chart, click-to-review `ClaimDrawer`, and downloadable `decisions.csv`.

---

## 6. Backend (`backend/`)

### Policy Engine Rules (`backend/policy_rules.py`)

Evaluated strictly in **Claims Policy v3, Section 7** order (stopping at the first applicable rule):

1. **Section 6 — Human Escalation:** Delivery record conflict (`6.1`), instruction/prompt-injection attack (`6.2`), or unverifiable checks (`6`).
2. **Section 5 — Duplicate Claims:** Later claim for a `shipment_id` already in `claims_history.csv` or earlier in the same batch (`(filed_on ASC, claim_id ASC)`) → `DENY`.
3. **Section 4 — Exclusions:** Late delivery only (`4.1` → `DENY`), clearly inadequate sender packing (`4.2` → `DENY`), or spoiled perishables (`4.3` → `ESCALATE` because the Perishables Addendum was not supplied).
4. **Sections 1–2 — Time Limits (calendar days, event date = day 0, inclusive):**
   - **Policy v2** (parcel `delivered_on` / `expected_on` before `2026-07-01`): 14 days damage (no photo required), 30 days loss.
   - **Policy v3** (`>= 2026-07-01`): 7 days visible damage, 14 days concealed damage, 30 days loss.
5. **Section 2.3 — Evidence:** In-time v3 concealed damage without a photo → `ESCALATE`.
6. **Section 3 — Amount Payable:**
   - With `declared_value`: `min(claimed_amount, declared_value)`.
   - Without `declared_value`: `min(claimed_amount, weight_kg × $30)` (v2) or `× $20` (v3).
7. **Section 8 / Finance Memo (14 Sep 2026):** Payouts **>`$500`** (`payable`, not `claimed`) → `ESCALATE` for named-person approval.

### HTTP API & RBAC Matrix (`backend/serve_dashboard.py`)

| Endpoint | Method | Rate Limit | Permission Required | Allowed Roles |
|---|---|---|---|---|
| `/api/health` | `GET` | — | Public | All |
| `/api/auth/me` | `GET` | 120 / min | Public | All |
| `/api/auth/signup` | `POST` | 10 / 5 min | Public (always assigns `handler`) | All |
| `/api/auth/login` | `POST` | 12 / 5 min | Public | All |
| `/api/auth/logout` | `POST` | — | Public | All |
| `/api/dashboard` | `GET` | 120 / min | `read` | `viewer`, `handler`, `approver`, `admin` |
| `/api/download/decisions.csv` | `GET` | 120 / min | `read` | `viewer`, `handler`, `approver`, `admin` |
| `/api/download/history_policy_audit.csv` | `GET` | 120 / min | `export_audit` | `handler`, `approver`, `admin` |
| `/api/reviews` | `POST` | 40 / min | `review` (`approve_high_value` for `>$500` Finance Memo override) | `handler`, `approver`, `admin` (`approver`/`admin` for `>$500`) |
| `/api/run` | `POST` | 8 / min | `run_pipeline` (sync run + `Idempotency-Key`) | `handler`, `approver`, `admin` |
| `/api/jobs/run` | `POST` | 8 / min | `run_pipeline` (async background job -> `202` + `job_id`) | `handler`, `approver`, `admin` |
| `/api/jobs/<id>` | `GET` | 120 / min | `run_pipeline` (poll status & live `done/total` progress) | `handler`, `approver`, `admin` |
| `/api/claims` | `GET` | 120 / min | `read` (paginated, filtered, cached) | `viewer`, `handler`, `approver`, `admin` |
| `/api/metrics` | `GET` | 120 / min | `read` (P50/P95/P99 latency, cache & breaker state) | `viewer`, `handler`, `approver`, `admin` |

---

## 7. Database (`output/claims_audit.db`)

- **Engine:** **SQLite 3** (`PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, 100% parameterized `?` queries).
- **Privacy Guarantee:** Never stores `customer_name`, email addresses, phone numbers, or unmasked `claim_text`.

| Table | Purpose | Columns |
|---|---|---|
| `users` | Dashboard accounts | `id`, `username` (UNIQUE), `password_hash` (`argon2id` + legacy `scrypt`), `role`, `created_at` |
| `claims_decisions` | Every pipeline run | `id`, `run_id`, `claim_id`, `shipment_id`, `decision`, `payout_amount`, `policy_basis`, `reason`, `is_duplicate`, `masked_claim_text`, `fraud_flags_json`, `decided_at` |
| `review_overrides` | Staff review notes & overrides | `id`, `claim_id`, `actor`, `actor_role`, `override_decision`, `note`, `created_at` |
| `audit_events` | Tamper-evident SHA-256 hash chain | `id`, `ts`, `actor`, `action`, `entity_id`, `details_json`, `prev_hash`, `row_hash` |

---

## 8. Key Results & Evaluation

- **Open Claims (`output/decisions.csv`, `n = 65`):** `30 APPROVE` (`$3,324.00` total payout), `13 DENY`, `22 ESCALATE` (`66.2%` auto-decided — the lawful policy ceiling on this batch).
- **Accuracy vs. Analyst Policy Audit (`n = 65`):**
  - Always-Approve Baseline: `46.2%` (`35` unsafe approves)
  - Keyword + Policy Engine (No LLM): `83.1%` decision / `73.8%` exact decision+basis (misses Spanish, typos/slang, sarcasm, indirect loss, green-door conflict, subtle prompt injection)
  - **Gemini Hybrid (`gemini-3.5-flash-lite` + Policy Engine):** **`100.0%`** (`65/65`, 95% Wilson CI `[94.4%, 100.0%]`, `0` unsafe approves, **est. `$0.00783`** total cost)
- **Historical Audit (`claims_history.csv`, `n = 140`):** `HND-07` approved `59/59` claims (`p = 0.001297`, Fisher's exact test), driving `21` of `25` policy breaches (`$966` overpaid on valid approvals + `$8,213` paid on non-approvable claims).
- **PII Masking Benchmark:** `13/65` open leaks and `26/140` history leaks in starter `privacy.py` reduced to **`0/205` leaks**.

---

## 9. Testing & Verification Commands

```powershell
# All 29 unit & security integration tests
.\venv\Scripts\python.exe -m unittest discover -s tests -v

# Evaluation suite (baselines, Fisher test, Wilson CIs, PII benchmark)
.\venv\Scripts\python.exe backend\evaluate.py

# Security scan (.gitignore, hardcoded keys, PII leaks, DB hash chain)
.\venv\Scripts\python.exe backend\security_audit.py

# Rebuild React frontend
Push-Location frontend; npm run build; Pop-Location
```

*(Note: Exclude `.env`, `venv/`, `frontend/node_modules/`, and `output/security.log` when zipping for submission.)*

---

## 10. AI Tools Disclosure

- **Google Gemini API (`gemini-3.5-flash-lite`):** Runtime structured fact extraction from PII-masked claim descriptions only (`0` PII leaks, `$0.00783` estimated spend for 65 claims).
- **Coding assistant (Antigravity / Gemini):** Used to audit policies and datasets, implement the privacy masker, deterministic policy engine, security controls, SQLite audit DB, evaluation suite, unit tests, React frontend, and documentation. All outputs and tests were executed and verified locally.
