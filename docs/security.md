# Security Architecture — Northline Parcels Claims AI

This document maps all **7 security domains** (including the 10 priority checks) to concrete implemented controls, verification commands, and **honest production infrastructure requirements**.

## 1. The 10 Priority Checks at a Glance

| # | Priority Check | Status | Where Implemented |
|---|---|---|---|
| 1 | **PII Detection & Masking** | Implemented (0/205 leaks) | `backend/privacy.py` (exact `customer_name`, sign-offs, 7+ digit phones, emails, addresses, fail-closed leak gate) |
| 2 | **API Key Protection** | Implemented | `.gitignore` excludes `.env`; `validate_api_key()` & `redact_secrets()` in `backend/security.py`; zero hardcoded keys verified by `security_audit.py` |
| 3 | **Prompt Injection Detection** | Implemented (defense-in-depth) | LLM classification (`instruction_attack`) **plus** deterministic regex/jailbreak override in `verify_ai_facts()` |
| 4 | **Input Validation** | Implemented | `validate_claim_row()`, `validate_upload_csv()`, `sanitize_text_for_llm()` |
| 5 | **Output Validation** | Implemented | Pydantic `ClaimFacts` schema + `verify_ai_facts()` cross-checks + enum/bounds checks in `policy_rules.py` |
| 6 | **SQL Injection Prevention** | Implemented | 100% parameterized SQLite queries (`?` placeholders) in `backend/audit_db.py` (zero string interpolation) |
| 7 | **CSV Injection Protection** | Implemented | `sanitize_csv_cell()` prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` on string CSV cells in `run_pipeline.py` & frontend CSV export |
| 8 | **Duplicate Claim Detection** | Implemented | `compute_duplicate_map()` across history + open CSVs (`(filed_on, claim_id)` deterministic order) |
| 9 | **Payment Limit Validation** | Implemented | Deterministic Finance Memo **$500 cap** on payable amount + RBAC (`approver`/`admin` required to override >$500 reviews) |
| 10 | **Audit Logging** | Implemented | Tamper-evident SHA-256 hash-chained SQLite DB (`output/claims_audit.db`) + secret-redacted JSONL (`output/security.log`) |

## 2. Full 7-Domain Matrix

| Domain | Implemented in Code | Production Infra Required |
|---|---|---|
| **1. API Security** | Key format validation, env protection (`.gitignore`), secret redaction, session + Bearer token auth, per-IP sliding-window rate limiter (`429` + `Retry-After`), request/JSON validation, strict same-origin/allowlist CORS | API gateway TLS/mTLS, distributed Redis rate limiter for multi-instance deployments |
| **2. Data Security** | PII detection & masking, Fernet AES-128-CBC+HMAC authenticated encryption (`AUDIT_ENCRYPTION_KEY`) for backups, `.csv` file type/size (≤2 MB)/UTF-8/row-cap (≤5,000) validation, CSV formula injection protection, parameterized SQL | KMS/HSM key rotation, full-disk encryption at rest, malware scanning for photo uploads |
| **3. AI Security** | Prompt-injection & jailbreak detection (LLM + deterministic union), invisible/bidi Unicode stripping & XML delimiter escaping, Pydantic schema + cross-field hallucination checks, PII scrub on AI summaries | Paid zero-training API SLA with Legal/Data Protection; continuous red-team suite |
| **4. Backend Security** | Input validation, `scrypt` hashed passwords + constant-time `hmac.compare_digest`, RBAC (`viewer`, `handler`, `approver`, `admin`), redacted error handling, JSONL security logs, path traversal guard (`safe_resolve_within`), `security_audit.py` scanner | CI/CD `pip-audit` + Bandit gates, non-root container, WAF |
| **5. Frontend Security** | Strict `Content-Security-Policy` (`script-src 'self'`), XSS escaping (`esc()` on every dynamic value), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `HttpOnly; SameSite=Strict` sessions | `Secure` cookie flag over HTTPS reverse proxy |
| **6. Database Security** | Parameterized SQLite WAL mode, zero PII stored in audit DB, online `Connection.backup()` with SHA-256 manifest + optional Fernet encryption, hash-chain integrity verifier (`verify_chain()`) | Managed PostgreSQL with least-privilege DB roles, PITR backups, separate audit sink |
| **7. Business & Claims Security** | Duplicate detection, Finance $500 payable cap, v2/v3 version cutoff, calendar-day validation, fraud indicators (`high_value_per_kg_ratio`, `claimed_exceeds_declared_value`, SQLi/XSS/injection payloads), fail-closed human escalation | Named-approver dual sign-off workflow, velocity fraud monitoring across accounts |

## 3. Running Security Verification

```powershell
# Static & PII & hash-chain security scan (runs pip-audit if installed)
.\venv\Scripts\python.exe backend\security_audit.py

# Security + policy + privacy unit tests
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```
