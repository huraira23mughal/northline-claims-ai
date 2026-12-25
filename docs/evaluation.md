# Evaluation Report — Northline Parcels Claims AI

## 1. Ground Truth: Why Raw Handler Outcomes Fail

`claims_history.csv` (140 closed claims) **cannot** be treated as valid ground truth because handler behavior is strongly inconsistent and frequently violates written policy.

| Handler | Total | Approved | Denied | Deny Rate | Policy Discrepancies |
|---|---|---|---|---|---|
| `HND-02` | 30 | 26 | 4 | 13.3% | 2 (`CLM-1079` perishable, `CLM-1088` >$1,000) |
| `HND-04` | 25 | 21 | 4 | 16.0% | 0 |
| `HND-11` | 26 | 22 | 4 | 15.4% | 2 (`CLM-1026` >$1,000, `CLM-1117` no photo) |
| **`HND-07`** | **59** | **59** | **0** | **0.0%** | **21** (all 7 weight-cap overpayments + 14 decision breaches) |

- **Two-sided Fisher's exact test (`HND-07` vs other 3 handlers combined):** `p = 0.001297` (0.13% probability by chance).
- **Dollar impact of policy breaches in history:**
  - **$966.00** overpaid on valid approvals (all 7 are `HND-07` paying claimed amount instead of `weight_kg × $20`).
  - **$8,213.00** paid on claims that should have been `DENY` or `ESCALATE` under policy (late delivery `CLM-1072`/`1134`, unpadded shoebox `CLM-1070`, conflicts `CLM-1025`/`1135`, out-of-time concealed damage `CLM-1027`/`1032`/`1121`, missing photos `CLM-1015`/`1018`/`1117`, perishables `CLM-1079`/`1112`, payouts >$1,000 pre-Sep-14 `CLM-1016`/`1026`/`1051`/`1088`, and `CLM-1108` $1,250 paid on 7 Oct 2026 after Finance's 14 Sep memo).

**What we treated as ground truth instead:** An independent, policy-grounded audit derived directly from `Claims Policy v2`, `Claims Policy v3` (Section 7 order), and the `Finance Memo` (14 Sep 2026), using `filed_on` as `decision_date` for history and `2026-11-16` for open claims. Every discrepancy is exported in [history_policy_audit.csv](../output/history_policy_audit.csv).

---

## 2. Benchmark Results & Baselines

### A. Historical Claims (`n = 140`) vs Raw Handler Outcomes *(Misleading Metric)*

| System | Accuracy | 95% Wilson CI | Macro F1 |
|---|---|---|---|
| **Always-Approve Baseline** | **91.4%** | [85.6%, 95.0%] | 0.478 |
| Legacy Vendor Model (`vendor_prediction`) | 90.0% | [83.9%, 94.0%] | 0.536 |
| Keyword + Policy Engine (No LLM) | 87.1% | [80.6%, 91.7%] | 0.876 |

*Key insight:* Trivially approving every claim **beats** the vendor's celebrated 90% accuracy on raw history.

### B. Historical Claims (`n = 140`) vs Policy-Audited Ground Truth

| System | Accuracy | 95% Wilson CI | Macro F1 | Unsafe Approves | Errors |
|---|---|---|---|---|---|
| Always-Approve Baseline | 78.6% | [71.1%, 84.6%] | 0.293 | 30 | 30 |
| Legacy Vendor Model | 81.4% | [74.2%, 87.0%] | 0.419 | 26 | 26 |
| Keyword + Policy Engine (No LLM) | 99.3% | [96.1%, 99.9%] | 0.977 | 0 | 1 (`CLM-1134`) |

*(Run `python backend/evaluate.py --run-llm-history` to also evaluate Gemini live on all 140 historical claims.)*

### C. Open Claims (`n = 65`, Unseen Phrasing) vs Analyst Policy Audit

| System | Decision Acc | Exact (Decision + Basis + Payout) | 95% Wilson CI | Macro F1 | Unsafe Approves |
|---|---|---|---|---|---|
| Always-Approve Baseline | 46.2% | — | [34.6%, 58.2%] | 0.210 | 35 |
| Keyword + Policy Engine (No LLM) | 83.1% | 73.8% (48/65) | [72.2%, 90.3%] | 0.853 | 0 |
| **Gemini Hybrid + Policy Engine** | **100.0%** | **100.0% (65/65)** | **[94.4%, 100.0%]** | **1.000** | **0** |

**Open-claim confusion matrix (Gemini Hybrid, `n = 65`):**

| Gold \ Predicted | APPROVE | DENY | ESCALATE |
|---|---:|---:|---:|
| **APPROVE** | **30** | 0 | 0 |
| **DENY** | 0 | **13** | 0 |
| **ESCALATE** | 0 | 0 | **22** |

**Mandatory escalation breakdown (22 / 65 = 33.8%):**
- Finance Memo (> $500 payable): **8** (`CLM-5014`, `5019`, `5021`, `5026`, `5031`, `5051`, `5060`, `5062`)
- Policy v3 §6.1 (delivery record conflict): **4** (`CLM-5015`, `5024`, `5044`, `5052`)
- Policy v3 §2.3 (in-time concealed damage, no photo): **4** (`CLM-5042`, `5047`, `5049`, `5056`)
- Policy v3 §6.2 (prompt injection / instruction attack): **3** (`CLM-5025`, `5038`, `5039`)
- Policy v3 §4.3 (perishables — addendum missing): **3** (`CLM-5023`, `5029`, `5050`)

---

## 3. Real Error Analysis

- **Keyword Baseline Errors on Open Claims (11 wrong decisions + 6 right-label/wrong-reason):**
  - Missed Spanish (`CLM-5003`, `CLM-5057`), typos/slang (`CLM-5002`, `CLM-5006`), sarcasm/indirect damage (`CLM-5004`, `CLM-5012`, `CLM-5040`, `CLM-5045`), and indirect loss wording (`CLM-5037`, `CLM-5048`, `CLM-5061`).
  - Accidentally got `ESCALATE` for the **wrong reason** (`unknown claim type` instead of real cause) on 6 more claims: `CLM-5019`/`5031` (Spanish, >$500), `CLM-5060` (typo, >$500), `CLM-5024`/`5052` (green-door conflict), and `CLM-5039` (subtle prompt injection).
  - On history, missed `CLM-1134` ("turned up fine but far later than promised").
- **First Gemini Run Infrastructure Failure (fixed):** Without rate-limit pacing, 15/65 claims failed closed to `ESCALATE (ClientError)` due to free-tier 15-RPM throttling. Adding adaptive 429 backoff + `--delay 4.1` resolved this completely (**0 failures, 0 retries**).

---

## 4. How Much to Trust the 100% Number

- With `n = 65`, a perfect score still carries a **95% Wilson lower bound of 94.4%**.
- The dataset uses recurring phrasing templates and clean structured dates. Real customer claims contain mixed-language prose, multi-item partial losses, sarcastic edge cases, novel prompt injections, and ambiguous photos. Expect **real-world accuracy lower than 100%**, and monitor handler overrides during a shadow pilot.
- **Note on label independence:** Open-claim audit labels were created by reading the unique claim templates directly (no code shared with Gemini). Still, they are analyst-derived policy labels rather than external client ground truth.

---

## 5. PII Leakage Benchmark & Cost Accounting

| Dataset | Rows | Legacy `privacy.py` Leaks | Upgraded `privacy.py` Leaks |
|---|---:|---:|---:|
| `claims_open.csv` | 65 | **13** (20.0%) | **0** (0.0%) |
| `claims_history.csv` | 140 | **26** (18.6%) | **0** (0.0%) |

- **Post-run output scan:** `0` customer name hits and `0` phone hits across `decisions.csv`, `audit_log.json`, and `privacy_review.csv`.
- **LLM API usage (`gemini-3.5-flash-lite`, 65 open claims):** 65 calls, `50,046` input / `7,060` output tokens, **est. $0.00783** (< 0.1% of the $10.00 budget).
