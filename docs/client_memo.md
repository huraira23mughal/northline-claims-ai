# Memo — Northline Parcels Claims AI

**To:** Dana Whitlock, Head of Claims  
**From:** Claims AI Delivery Team  
**Date:** 16 November 2026  
**Subject:** Claims AI recommendation — go live with guardrails, not 95% automation

---

### Recommendation

Deploy the hybrid triage system **in shadow mode for two weeks**, then move eligible approvals and denials to live automation while routing flagged claims to handlers. On the 65 open claims, it recommends **30 approvals ($3,324 total), 13 denials, and 22 human escalations (66.2% auto-decided)** — with every decision tied to a written policy section and a plain-English reason handlers can verify and share with customers.

### Where I disagree with the brief

1. **95% full automation is not lawful under current policy.** On the 65 open claims, **22 (33.8%) must go to a person** by rule: 8 payouts above Finance's temporary **$500 cap** (14 Sep 2026 memo), 4 disputed delivery records, 3 attempts to instruct the system to auto-approve, 3 spoiled perishable claims missing the Perishables Addendum, and 4 in-time concealed-damage claims missing a photo. Even with perfect AI, the ceiling on this batch is **66.2%**, not 95%.
2. **Do not train on `claims_history.csv`.** One handler (`HND-07`) processed **59 of 140** closed claims and approved **100% (59/59)**, compared with ~13–16% denials for the other three handlers (`p = 0.0013`). Across the file, **25 claims break written policy**: **$966** was overpaid above the $20/kg cap and **$8,213** was paid on claims that should have been denied or escalated (including late-delivery claims, poor sender packaging, disputes, missing photos, and a $1,250 payout after Finance's $500 memo).
3. **The prior vendor's "90%" is misleading.** Always clicking *Approve* scores **91.4%** against raw history — beating the vendor's **90.0%**. Against written policy, the vendor drops to **81.4%** and wrongly approves **26 claims**.
4. **Do not "lean towards paying" when uncertain.** Doing so breaches policy and Finance controls. When records conflict or facts are unclear, the right action is **escalate to a handler**.
5. **The Support FAQ needs immediate correction.** It states "7 days for everything" (wrong for pre-July parcels and concealed damage, both 14 days), "usually whatever they claim" (ignores $20/$30/kg caps), and "$1,000 sign-off" (superseded by Finance's $500 limit).

### What the system will and will not do

- **Will:** Mask customer names and contact details before any AI call; read messy, slang, sarcastic, or Spanish claim text; enforce exact calendar-day deadlines, v2/v3 caps, duplicate checks, and Finance's $500 limit in auditable code; log a reason and policy section for every decision.
- **Will not:** Pay above $500 without a named approver; decide spoiled perishables without the missing addendum; inspect attached photos; or follow instructions embedded inside a customer's message.

### Key risks

- **Privacy / AI vendor tier:** The Data Protection Lead requires a service that **does not train on customer data**. Before sending real claims in production, Legal/IT must confirm a **paid, zero-training API tier** (our pilot also hit a free-tier rate limit on the first run).
- **Small test sample:** The 65 open claims are clean enough for a pilot check, not proof of 100% real-world accuracy. Ongoing human spot-checks are essential.

### What I need from you

1. **Supply the Perishables Addendum** (or confirm perishables remain manual).
2. **Confirm the named approver(s)** for payouts above $500 until Finance lifts the audit memo.
3. **Update the Support FAQ** and ask the intake form to require a photo for concealed-damage claims (removes up to 4 of 22 escalations).
4. **Reset the COO target** to ~65–75% safe auto-decision while the $500 memo applies, and confirm a paid zero-training API agreement with IT/Legal.

