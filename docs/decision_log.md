# Decision Log — Northline Parcels Claims AI

## 1. Conflicts and Gaps Found (and How Each Was Resolved)

| # | Conflict / Gap | Source(s) | Resolution |
|---|---|---|---|
| 1 | **95% auto-decision target vs mandatory escalations** | Client email vs Policy v3 §2.3, §4.3, §6 & Finance Memo | Followed written policy and Finance controls. On `claims_open.csv`, 22/65 (33.8%) must escalate, capping safe automation at **66.2%**. |
| 2 | **"Learn from handlers" vs handler policy violations** | Client email vs `claims_history.csv` | Audited all 140 rows independently. Found `HND-07` approved 59/59 claims (`p = 0.0013`) with 21 policy breaches (and 4 breaches across `HND-02`/`HND-11`). Grounded rules in written policy, never handler outcomes. |
| 3 | **Auto-approval limit: $1,000 vs $500** | Policy v3 §8 & FAQ vs Finance Memo (14 Sep 2026) | Applied **$500 temporary cap** on *payable* amount (not claimed amount) for every claim decided after 14 Sep 2026, regardless of filing date. All open claims approved now fall under this cap (8 escalated). |
| 4 | **Damage deadlines: "7 days for all" vs versioned rules** | Support FAQ (3 Jul 2026) vs Policy v2 §1 & v3 §2.1–2.2 | Ignored outdated FAQ. Pre-1 Jul 2026 deliveries use **v2 (14 days, no photo)**; on/after 1 Jul use **v3 (7d visible, 14d concealed + photo required if in time)**. Loss uses 30d from `expected_on`. |
| 5 | **Payout caps: "whatever they claim" vs weight/value caps** | Support FAQ vs Policy v2 §3 & v3 §3.1–3.2 | Without declared value: `min(claimed, weight_kg × $30)` for v2 and `× $20` for v3. With declared value: `min(claimed, declared_value)`. |
| 6 | **Missing Perishables Addendum** | Policy v3 §4.3 & FAQ | Addendum was not supplied. Treated as a policy gap and routed spoiled perishable claims (`CLM-5023`, `CLM-5029`, `CLM-5050`) to **ESCALATE**. |
| 7 | **Missing Data Protection SLA detail** | Data Handling Note (2 Nov 2026) | Note allows sending masked text only if the AI provider **does not train on it**. Enforced aggressive masking + fail-closed leak gate in code; flagged paid zero-training API confirmation as a launch blocker in the client memo. |
| 8 | **"Lean towards paying when in doubt"** | Client email vs Policy v3 §6 & Finance Memo | Overruled in favor of **fail-closed escalation** whenever facts are uncertain, missing, or conflicting. |
| 9 | **Order of assessment when multiple rules fire** | Policy v3 §7 | Enforced strict order in code: **§6 → §5 → §4 → §2 (time limits) → §2.3 (photo) → §3 (payout) → Finance cap**. Example: `CLM-5015` and `CLM-5044` are 9 days late *and* dispute the delivery date → **ESCALATE (§6.1)**, not DENY. |
| 10 | **Unseen edge cases in open claims** | `claims_open.csv` vs `claims_history.csv` | History contained zero prompt injections, zero duplicates, zero Spanish claims, and zero sarcasm/slang. Built LLM extraction + Python duplicate detection + adversarial prompt guidance specifically to generalize. |

## 2. Assumptions Made (and What Changes If Wrong)

1. **Decision date for open claims is 16 Nov 2026** (date of Dana's email). *If wrong (e.g., Finance memo already lifted in writing):* the 5 payouts between $500 and $1,000 (`CLM-5026`, `CLM-5031`, `CLM-5051`, `CLM-5060`, `CLM-5062`) would shift from `ESCALATE` to `APPROVE`, raising auto-decided rate from 66.2% to **73.8%**. The 3 claims >$1,000 (`CLM-5014`, `CLM-5019`, `CLM-5021`) would still escalate under Policy v3 §8.
2. **Duplicate tie-breaking uses `(filed_on ASC, claim_id ASC)`.** *If wrong (e.g., timestamps exist in a source system):* same-day duplicate pairs should use exact filing timestamp rather than `claim_id`.
3. **Calendar-day arithmetic uses exact dates provided in CSV** (`expected_on` for loss, `delivered_on` for damage, day 0 inclusive). *If timezone offsets or DST shift late-evening filings across midnight:* boundary claims (day 7, day 14, day 30) need timestamped UTC/local dates.
4. **No other exclusions apply to `CLM-5023`/`5029`/`5050` beyond perishables.** *If the Perishables Addendum outright excludes unrefrigerated food/flowers or enforces a shorter deadline (e.g., 48 hours):* those 3 claims would become `DENY` instead of `ESCALATE`.
5. **Declared value column always represents valid purchased cover.** *If unpaid or expired cover records can appear in that column:* an active-cover flag is needed from the booking system.
6. **Customer name tokens of length ≥ 4 are safe to redact case-sensitively.** *If a surname equals a capitalized ordinary word starting a sentence:* a masked `[NAME]` could slightly obscure phrasing (never unsafe, just minor readability loss).

## 3. What I Tried That Did Not Work

1. **Starter `privacy.py` regex masker leaked 39 / 205 records.** Testing against the actual CSVs caught **13/65 leaks** in `claims_open.csv` and **26/140** in `claims_history.csv`: email sign-offs (`Regards, <Name>`) were missed entirely, and the phone regex required 9+ characters so 8-character numbers (`555-xxxx`) slipped straight through. Rewrote `privacy.py` to scrub the row's structured `customer_name`, email sign-offs, and 7-digit phone numbers (while preserving ISO dates), and added a fail-closed `find_potential_pii()` gate.
2. **Using raw `claims_history.csv` (and the vendor's 90% metric) as a benchmark.** Always predicting `APPROVE` achieved **91.4%** on raw history, beating the vendor's 90.0%. Auditing the rows exposed `HND-07`'s 100% approval anomaly and 25 policy violations ($9,179 in total errors/overpayments). Replaced raw labels with an independent policy-audited ground truth.
3. **First live Gemini batch run hit HTTP 429 rate limits on 15 / 65 claims.** The initial retry backoff (`1.5s`, `3.0s`) was shorter than the free-tier 15-RPM window, causing 15 claims to fail closed to `ESCALATE (ClientError)`. Added adaptive 429 retry-delay parsing and an optional `--delay` pacing flag (`4.1s`), producing **65/65 clean extractions** with zero retries and zero failures (~$0.0078 estimated cost).
4. **Pure keyword/regex baseline for unseen claim phrasing.** On `claims_open.csv`, it missed Spanish (`CLM-5003`/`5019`/`5031`/`5057`), typos/slang (`CLM-5002`/`5006`/`5060`), sarcasm (`CLM-5004`/`5012`/`5040`/`5045`), subtle loss phrasing (`CLM-5037`/`5048`/`5061`), green-door conflicts (`CLM-5024`/`5052`), and subtle prompt injection (`CLM-5039`). Even worse, 6 of its "correct" `ESCALATE` labels had the **wrong `policy_basis`** (true decision+basis accuracy: **73.8%**, vs **100.0%** for Gemini hybrid).

## 4. What Was Left Out & Next Two Weeks

**Left out intentionally:** image inspection of attached photos (no photo files supplied), automated customer email replies, authentication/RBAC for the local review dashboard, live database persistence (handler notes use browser `localStorage`), and automated LLM evaluation on all 140 historical claims in CI (available via `evaluate.py --run-llm-history`).

**With two more weeks:**
1. Run a **2-week shadow pilot** comparing live AI outputs against senior handlers (`HND-02`, `HND-04`, `HND-11`) on real messy, multilingual, and multi-item claims, tracking true real-world error rates.
2. Integrate **photo verification** (confirming a damage photo actually exists, isn't blank/duplicate, and matches the item) and add **intake-time photo prompts** for concealed damage.
3. Build a **versioned policy config + Finance memo toggle** with named-approver sign-off workflow and immutable audit database.
4. Expand **red-teaming** for novel prompt injections (encoded/multilingual/indirect) and verify **paid zero-training API contract** with Legal/Data Protection before production traffic.
5. Add **automated monitoring** for per-handler override rates (to catch another `HND-07` anomaly early) and escalation drift.
