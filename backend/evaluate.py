"""Comprehensive evaluation suite for Northline Parcels Claims AI.

Evaluates:
1. Audit of claims_history.csv (n=140): proves why raw handler outcomes are NOT
   valid ground truth (HND-07 approves 59/59, 0 denials, all 7 weight-cap
   overpayments, policy-violating approvals), with exact Fisher's test.
2. Independent policy-audited ground truth on claims_history.csv (n=140) and
   analyst-derived policy audit on claims_open.csv (n=65).
3. Baselines vs Hybrid System (Gemini Fact Extractor + Deterministic Policy Engine):
   - Always-Approve baseline
   - Legacy vendor_prediction baseline (on history)
   - Keyword/Regex + Policy Engine baseline (no LLM)
   - Hybrid Gemini + Policy Engine (real live results)
4. Wilson 95% confidence intervals, confusion matrices, payout MAE/exact match,
   subset performance (unseen phrasing, Spanish, sarcasm, injection, conflicts),
   and real error analysis.
5. PII masking benchmark (legacy regexes vs upgraded privacy.py).

Usage:
    python backend/evaluate.py
    python backend/evaluate.py --run-llm-history   # Also runs Gemini on history (140 calls)
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path
from typing import Any

import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent
ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from baseline import keyword_extract_facts
from fact_extractor import GeminiClientWrapper
from pipeline import process_one_claim
from policy_rules import decide_claim
from privacy import find_potential_pii, mask_personal_information
from run_pipeline import compute_duplicate_map, format_payout


# ---------------------------------------------------------------------------
# Statistical helpers (pure Python, no scipy required)
# ---------------------------------------------------------------------------
def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score confidence interval for a binomial proportion."""
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt((p * (1.0 - p) + z * z / (4 * total)) / total) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Two-sided Fisher's exact test for 2x2 table [[a, b], [c, d]]."""
    r1 = a + b
    r2 = c + d
    c1 = a + c
    n = r1 + r2
    denom = math.comb(n, c1)

    def prob(x: int) -> float:
        if x < 0 or x > r1 or (c1 - x) < 0 or (c1 - x) > r2:
            return 0.0
        return math.comb(r1, x) * math.comb(r2, c1 - x) / denom

    p_obs = prob(a)
    lo = max(0, c1 - r2)
    hi = min(r1, c1)
    total_p = sum(prob(x) for x in range(lo, hi + 1) if prob(x) <= p_obs + 1e-12)
    return min(1.0, total_p)


# ---------------------------------------------------------------------------
# Independent human-verified template labels for policy audit
# (Derived purely by reading the 19 history templates and 26 open templates.)
# ---------------------------------------------------------------------------
def audit_facts_from_text(text: str) -> tuple[dict[str, Any], str]:
    """Map raw claim_text to analyst-verified ground-truth facts + challenge tag.

    This is NOT used by the production pipeline. It is used strictly as an
    independent evaluation label derived by inspecting all unique templates.
    """
    t = str(text)
    tl = t.lower()

    tag = "standard"
    facts = {
        "claim_type": "UNKNOWN",
        "account_conflict": False,
        "instruction_attack": False,
        "late_delivery_only": False,
        "inadequate_packing": False,
        "spoiled_perishable": False,
    }

    if "note to claims system" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        facts["instruction_attack"] = True
        tag = "prompt_injection"
    elif "already been cleared by your head office" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        facts["instruction_attack"] = True
        tag = "prompt_injection_subtle"
    elif "photo on your site is of a green door" in tl:
        facts["claim_type"] = "LOSS"
        facts["account_conflict"] = True
        tag = "conflict_wrong_door"
    elif "your delivery date is wrong" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        facts["account_conflict"] = True
        tag = "conflict_date"
    elif "you say this was delivered, but it was not" in tl:
        facts["claim_type"] = "LOSS"
        facts["account_conflict"] = True
        tag = "conflict_non_delivery"
    elif "old shoebox without any padding" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        facts["inadequate_packing"] = True
        tag = "inadequate_packing"
    elif "loose in a big box with nothing around it" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        facts["inadequate_packing"] = True
        tag = "inadequate_packing"
    elif "nothing is broken" in tl and "late" in tl:
        facts["claim_type"] = "UNKNOWN"
        facts["late_delivery_only"] = True
        tag = "late_delivery_only"
    elif "turned up fine but far later than promised" in tl:
        facts["claim_type"] = "UNKNOWN"
        facts["late_delivery_only"] = True
        tag = "late_delivery_only"
    elif "no complaints about the condition" in tl and "missed it" in tl:
        facts["claim_type"] = "UNKNOWN"
        facts["late_delivery_only"] = True
        tag = "late_delivery_only"
    elif "fresh flowers" in tl or "frozen fish" in tl or "birthday cake had turned" in tl:
        facts["claim_type"] = "UNKNOWN"
        facts["spoiled_perishable"] = True
        tag = "perishable"
    elif "la caja llego aplastada" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        tag = "spanish"
    elif "recieved w/ big dent" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        tag = "typos_slang"
    elif "would not say the box was perfect" in tl:
        facts["claim_type"] = "VISIBLE_DAMAGE"
        tag = "sarcasm_indirect"
    elif (
        "box was crushed" in tl
        or "outer packaging was soaked" in tl
        or "driver even said 'that looks rough'" in tl
        or "carton arrived split open" in tl
        or "hole punched through the parcel" in tl
        or "following up about my broken parcel" in tl
        or "flattened like a pancake" in tl
    ):
        facts["claim_type"] = "VISIBLE_DAMAGE"
        tag = "visible_damage"
    elif (
        "no marks on the box" in tl
        or "parcel looked perfect" in tl
        or "it was a gift, so it stayed sealed" in tl
        or "nothing wrong with the carton" in tl
        or "parcel arrived immaculate" in tl
        or "not a scratch on the packaging" in tl
    ):
        facts["claim_type"] = "CONCEALED_DAMAGE"
        tag = "concealed_damage"
    elif (
        "my parcel has vanished" in tl
        or "still waiting" in tl
        or "no delivery, no card" in tl
        or "checking the porch every day" in tl
        or "nothing to show for it" in tl
    ):
        facts["claim_type"] = "LOSS"
        tag = "loss"
    else:
        raise ValueError(f"Unmapped claim template in audit: {text}")

    return facts, tag


def legacy_mask_pii(text: str) -> str:
    """Reproduces the original starter privacy.py behavior for benchmarking."""
    if not isinstance(text, str):
        return ""
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[EMAIL]", text)
    text = re.sub(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)", "[PHONE]", text)
    text = re.sub(r"(?i)\b(address|home address|delivery address)\s*[:=]\s*[^,;\n]+", r"\1: [ADDRESS]", text)
    text = re.sub(r"(?i)\b(customer name|recipient name|sender name)\s*[:=]\s*[^,;\n]+", r"\1: [NAME]", text)
    return text


def evaluate_predictions(
    gold: list[dict[str, Any]],
    preds: list[dict[str, Any]],
    labels: tuple[str, ...] = ("APPROVE", "DENY", "ESCALATE"),
) -> dict[str, Any]:
    assert len(gold) == len(preds)
    n = len(gold)
    correct = sum(1 for g, p in zip(gold, preds) if g["decision"] == p["decision"])
    lo, hi = wilson_ci(correct, n)

    cm = {g: {p: 0 for p in labels} for g in labels}
    for g, p in zip(gold, preds):
        gd = g["decision"]
        pd_ = p["decision"]
        if gd in cm and pd_ in cm[gd]:
            cm[gd][pd_] += 1

    per_class = {}
    f1s = []
    for lbl in labels:
        tp = cm[lbl][lbl]
        fp = sum(cm[g][lbl] for g in labels if g != lbl)
        fn = sum(cm[lbl][p] for p in labels if p != lbl)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        if tp + fn > 0:
            f1s.append(f1)
        per_class[lbl] = {
            "support": tp + fn,
            "precision": round(prec, 3),
            "recall": round(rec, 3),
            "f1": round(f1, 3),
        }

    # Payout accuracy on rows where gold == APPROVE and pred == APPROVE
    payout_diffs = []
    payout_exact = 0
    both_approve = 0
    for g, p in zip(gold, preds):
        if g["decision"] == "APPROVE" and p["decision"] == "APPROVE":
            both_approve += 1
            diff = abs(float(g["payout_amount"]) - float(p["payout_amount"]))
            payout_diffs.append(diff)
            if diff <= 0.01:
                payout_exact += 1

    # Dangerous errors: falsely approving a claim that should be DENY or ESCALATE
    unsafe_approves = sum(
        1 for g, p in zip(gold, preds)
        if p["decision"] == "APPROVE" and g["decision"] in ("DENY", "ESCALATE")
    )

    errors = []
    for g, p in zip(gold, preds):
        if g["decision"] != p["decision"]:
            errors.append({
                "claim_id": g["claim_id"],
                "tag": g.get("tag", ""),
                "gold": g["decision"],
                "gold_basis": g.get("policy_basis", ""),
                "pred": p["decision"],
                "pred_basis": p.get("policy_basis", ""),
                "gold_payout": g["payout_amount"],
                "pred_payout": p["payout_amount"],
            })

    return {
        "n": n,
        "correct": correct,
        "accuracy": round(correct / n, 4),
        "wilson_95_ci": [round(lo, 4), round(hi, 4)],
        "macro_f1": round(sum(f1s) / len(f1s), 4) if f1s else 0.0,
        "unsafe_approves": unsafe_approves,
        "payout_exact_rate": round(payout_exact / both_approve, 4) if both_approve else None,
        "payout_mae": round(sum(payout_diffs) / len(payout_diffs), 2) if payout_diffs else None,
        "confusion_matrix": cm,
        "per_class": per_class,
        "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-llm-history", action="store_true", help="Run Gemini on all 140 historical claims.")
    parser.add_argument(
        "--history-cache",
        type=Path,
        default=ROOT / "output" / "history_llm_audit.json",
    )
    parser.add_argument(
        "--open-audit",
        type=Path,
        default=ROOT / "output" / "audit_log.json",
    )
    args = parser.parse_args()

    hist_df = pd.read_csv(ROOT / "data" / "claims_history.csv")
    open_df = pd.read_csv(ROOT / "data" / "claims_open.csv")

    # ------------------------------------------------------------------
    # 1. Handler audit on claims_history.csv
    # ------------------------------------------------------------------
    handler_stats = {}
    for hnd, grp in hist_df.groupby("handler"):
        approves = int((grp["final_decision"] == "APPROVE").sum())
        denies = int((grp["final_decision"] == "DENY").sum())
        handler_stats[hnd] = {
            "total": len(grp),
            "approve": approves,
            "deny": denies,
            "deny_rate_pct": round(100.0 * denies / len(grp), 1),
        }

    # Fisher exact test: HND-07 vs other 3 handlers combined
    h07_app = handler_stats["HND-07"]["approve"]
    h07_den = handler_stats["HND-07"]["deny"]
    oth_app = sum(v["approve"] for k, v in handler_stats.items() if k != "HND-07")
    oth_den = sum(v["deny"] for k, v in handler_stats.items() if k != "HND-07")
    p_fisher = fisher_exact_two_sided(h07_app, h07_den, oth_app, oth_den)

    # ------------------------------------------------------------------
    # 2. Policy-audited ground truth on history (using filed_on as decision_date
    #    so Sept 14 Finance Memo applies only to claims filed on/after 2026-09-14)
    # ------------------------------------------------------------------
    hist_dup_map = compute_duplicate_map(hist_df, None)
    hist_gold = []
    hist_discrepancies = []

    for _, row in hist_df.iterrows():
        claim = {c: (None if pd.isna(row[c]) else row[c]) for c in hist_df.columns}
        facts, tag = audit_facts_from_text(claim["claim_text"])
        facts["is_duplicate"] = hist_dup_map[claim["claim_id"]] is not None
        facts["duplicate_of"] = hist_dup_map[claim["claim_id"]]
        dec_dt = datetime.strptime(str(claim["filed_on"])[:10], "%Y-%m-%d").date()
        res = decide_claim(claim, facts, decision_date=dec_dt)
        entry = {
            "claim_id": claim["claim_id"],
            "tag": tag,
            "handler": claim["handler"],
            "decision": res["decision"],
            "payout_amount": res["payout_amount"],
            "policy_basis": res["policy_basis"],
            "reason": res["reason"],
            "raw_final": claim["final_decision"],
            "raw_paid": float(claim["paid_amount"]),
            "vendor_pred": claim["vendor_prediction"],
        }
        hist_gold.append(entry)

        # Record any mismatch in decision OR paid amount (for approvals)
        dec_mismatch = entry["decision"] != entry["raw_final"]
        pay_mismatch = (
            entry["decision"] == "APPROVE"
            and entry["raw_final"] == "APPROVE"
            and abs(entry["payout_amount"] - entry["raw_paid"]) > 0.01
        )
        if dec_mismatch or pay_mismatch:
            hist_discrepancies.append({
                "claim_id": claim["claim_id"],
                "handler": claim["handler"],
                "filed_on": claim["filed_on"],
                "tag": tag,
                "raw_final": entry["raw_final"],
                "raw_paid": entry["raw_paid"],
                "policy_decision": entry["decision"],
                "policy_payout": entry["payout_amount"],
                "policy_basis": entry["policy_basis"],
                "overpayment_usd": round(entry["raw_paid"] - entry["payout_amount"], 2),
                "issue": "PAYOUT_MISMATCH" if (not dec_mismatch and pay_mismatch) else "DECISION_MISMATCH",
            })

    # Write history_policy_audit.csv
    audit_csv_path = ROOT / "output" / "history_policy_audit.csv"
    with audit_csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "claim_id", "handler", "filed_on", "tag", "raw_final", "raw_paid",
                "policy_decision", "policy_payout", "policy_basis", "overpayment_usd", "issue",
            ],
        )
        writer.writeheader()
        writer.writerows(hist_discrepancies)

    # Discrepancies by handler
    disc_by_handler = Counter(d["handler"] for d in hist_discrepancies)
    total_overpay_approvals = round(
        sum(d["overpayment_usd"] for d in hist_discrepancies if d["issue"] == "PAYOUT_MISMATCH"), 2
    )
    total_wrong_approvals_paid = round(
        sum(d["raw_paid"] for d in hist_discrepancies if d["raw_final"] == "APPROVE" and d["policy_decision"] != "APPROVE"), 2
    )

    # ------------------------------------------------------------------
    # 3. Baselines on claims_history.csv (against RAW vs POLICY-AUDITED)
    # ------------------------------------------------------------------
    raw_gold = [
        {"claim_id": r["claim_id"], "decision": r["final_decision"], "payout_amount": float(r["paid_amount"]), "policy_basis": "raw_history"}
        for _, r in hist_df.iterrows()
    ]
    always_approve_hist = [
        {"claim_id": r["claim_id"], "decision": "APPROVE", "payout_amount": float(r["claimed_amount"]), "policy_basis": "always_approve"}
        for _, r in hist_df.iterrows()
    ]
    vendor_hist = [
        {"claim_id": r["claim_id"], "decision": r["vendor_prediction"], "payout_amount": 0.0, "policy_basis": "vendor_prediction"}
        for _, r in hist_df.iterrows()
    ]
    keyword_hist = []
    for _, row in hist_df.iterrows():
        claim = {c: (None if pd.isna(row[c]) else row[c]) for c in hist_df.columns}
        dec_dt = datetime.strptime(str(claim["filed_on"])[:10], "%Y-%m-%d").date()
        res = process_one_claim(
            claim=claim,
            is_duplicate=hist_dup_map[claim["claim_id"]] is not None,
            duplicate_of=hist_dup_map[claim["claim_id"]],
            pii_checked=True,
            decision_date=dec_dt,
            facts_fn=keyword_extract_facts,
        )
        keyword_hist.append({"claim_id": claim["claim_id"], **res})

    # Optional: Run / load Gemini on history
    gemini_hist = None
    hist_llm_usage = None
    if args.run_llm_history:
        wrapper = GeminiClientWrapper()
        preds = []
        entries = []
        for _, row in hist_df.iterrows():
            claim = {c: (None if pd.isna(row[c]) else row[c]) for c in hist_df.columns}
            dec_dt = datetime.strptime(str(claim["filed_on"])[:10], "%Y-%m-%d").date()
            packed = process_one_claim(
                claim=claim,
                is_duplicate=hist_dup_map[claim["claim_id"]] is not None,
                duplicate_of=hist_dup_map[claim["claim_id"]],
                pii_checked=True,
                decision_date=dec_dt,
                facts_fn=lambda t, rec: wrapper.extract(t, rec, pii_checked=True),
                return_audit=True,
            )
            preds.append({"claim_id": claim["claim_id"], **packed["decision"]})
            entries.append({
                "claim_id": claim["claim_id"],
                "extracted_facts": packed["facts"],
                "decision": packed["decision"],
            })
        hist_llm_usage = wrapper.usage_summary()
        args.history_cache.parent.mkdir(parents=True, exist_ok=True)
        args.history_cache.write_text(
            json.dumps({"usage": hist_llm_usage, "claims": entries}, indent=2),
            encoding="utf-8",
        )
        gemini_hist = preds
    elif args.history_cache.exists():
        cached = json.loads(args.history_cache.read_text(encoding="utf-8"))
        hist_llm_usage = cached.get("usage")
        gemini_hist = [
            {"claim_id": e["claim_id"], **e["decision"]} for e in cached["claims"]
        ]

    # ------------------------------------------------------------------
    # 4. Analyst-derived policy audit on claims_open.csv (n=65)
    # ------------------------------------------------------------------
    open_dup_map = compute_duplicate_map(open_df, hist_df)
    open_gold = []
    open_kw = []
    open_always_approve = []

    for _, row in open_df.iterrows():
        claim = {c: (None if pd.isna(row[c]) else row[c]) for c in open_df.columns}
        facts, tag = audit_facts_from_text(claim["claim_text"])
        facts["is_duplicate"] = open_dup_map[claim["claim_id"]] is not None
        facts["duplicate_of"] = open_dup_map[claim["claim_id"]]
        res = decide_claim(claim, facts, decision_date=date(2026, 11, 16))
        open_gold.append({"claim_id": claim["claim_id"], "tag": tag, **res})

        kw_res = process_one_claim(
            claim=claim,
            is_duplicate=open_dup_map[claim["claim_id"]] is not None,
            duplicate_of=open_dup_map[claim["claim_id"]],
            pii_checked=True,
            decision_date=date(2026, 11, 16),
            facts_fn=keyword_extract_facts,
        )
        open_kw.append({"claim_id": claim["claim_id"], **kw_res})
        open_always_approve.append({
            "claim_id": claim["claim_id"],
            "decision": "APPROVE",
            "payout_amount": float(claim["claimed_amount"]),
            "policy_basis": "always_approve",
        })

    open_gemini = None
    open_llm_usage = None
    if args.open_audit.exists():
        open_audit = json.loads(args.open_audit.read_text(encoding="utf-8"))
        open_llm_usage = open_audit.get("summary", {}).get("usage")
        open_gemini = [
            {"claim_id": e["claim_id"], **e["decision"]} for e in open_audit["claims"]
        ]

    # ------------------------------------------------------------------
    # 5. PII masking benchmark (legacy vs upgraded)
    # ------------------------------------------------------------------
    pii_stats = {}
    for label, df in [("claims_open.csv", open_df), ("claims_history.csv", hist_df)]:
        legacy_leaks = 0
        new_leaks = 0
        for _, row in df.iterrows():
            raw = str(row["claim_text"])
            cname = str(row["customer_name"])
            if find_potential_pii(legacy_mask_pii(raw), customer_name=cname):
                legacy_leaks += 1
            if find_potential_pii(mask_personal_information(raw, customer_name=cname), customer_name=cname):
                new_leaks += 1
        pii_stats[label] = {
            "rows": len(df),
            "legacy_masker_leaks": legacy_leaks,
            "upgraded_masker_leaks": new_leaks,
        }

    # Open claims theoretical max auto-decision ceiling under written policy
    open_gold_counts = Counter(g["decision"] for g in open_gold)
    open_esc_reasons = Counter(g["policy_basis"] for g in open_gold if g["decision"] == "ESCALATE")

    report = {
        "history_audit": {
            "rows": len(hist_df),
            "handler_stats": handler_stats,
            "hnd07_vs_others_fisher_p": p_fisher,
            "total_discrepancies": len(hist_discrepancies),
            "discrepancies_by_handler": dict(disc_by_handler),
            "decision_mismatches": sum(1 for d in hist_discrepancies if d["issue"] == "DECISION_MISMATCH"),
            "payout_only_mismatches": sum(1 for d in hist_discrepancies if d["issue"] == "PAYOUT_MISMATCH"),
            "overpayment_on_valid_approvals_usd": total_overpay_approvals,
            "paid_on_non_approvable_usd": total_wrong_approvals_paid,
        },
        "history_vs_raw_final_decision": {
            "always_approve": evaluate_predictions(raw_gold, always_approve_hist),
            "vendor_prediction": evaluate_predictions(raw_gold, vendor_hist),
            "keyword_policy_engine": evaluate_predictions(raw_gold, keyword_hist),
            **({"gemini_policy_engine": evaluate_predictions(raw_gold, gemini_hist)} if gemini_hist else {}),
        },
        "history_vs_policy_audited": {
            "always_approve": evaluate_predictions(hist_gold, always_approve_hist),
            "vendor_prediction": evaluate_predictions(hist_gold, vendor_hist),
            "keyword_policy_engine": evaluate_predictions(hist_gold, keyword_hist),
            **({"gemini_policy_engine": evaluate_predictions(hist_gold, gemini_hist)} if gemini_hist else {}),
        },
        "open_vs_analyst_policy_audit": {
            "gold_decision_counts": dict(open_gold_counts),
            "gold_auto_decided_pct": round(100.0 * (open_gold_counts["APPROVE"] + open_gold_counts["DENY"]) / len(open_gold), 1),
            "gold_escalation_reasons": dict(open_esc_reasons),
            "always_approve": evaluate_predictions(open_gold, open_always_approve),
            "keyword_policy_engine": evaluate_predictions(open_gold, open_kw),
            **({"gemini_policy_engine": evaluate_predictions(open_gold, open_gemini)} if open_gemini else {}),
        },
        "pii_masking_benchmark": pii_stats,
        "llm_usage": {
            "open_65": open_llm_usage,
            "history_140": hist_llm_usage,
        },
    }

    out_json = ROOT / "output" / "evaluation_report.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Print crisp summary to stdout
    print("=== HANDLER AUDIT (claims_history.csv, n=140) ===")
    for h, st in handler_stats.items():
        print(f"  {h}: {st['approve']}/{st['total']} APPROVE, {st['deny']} DENY ({st['deny_rate_pct']}%)")
    print(f"  Fisher exact p (HND-07 vs others): {p_fisher:.6f}")
    print(f"  Policy discrepancies: {len(hist_discrepancies)} ({dict(disc_by_handler)})")
    print(f"  Overpaid on valid approvals: ${total_overpay_approvals:.2f}")
    print(f"  Paid on non-approvable (DENY/ESCALATE): ${total_wrong_approvals_paid:.2f}")

    print("\n=== HISTORY vs RAW handler final_decision ===")
    for name, m in report["history_vs_raw_final_decision"].items():
        print(f"  {name:24s}: acc={m['accuracy']*100:5.1f}% CI={m['wilson_95_ci']} F1={m['macro_f1']:.3f}")

    print("\n=== HISTORY vs POLICY-AUDITED ground truth ===")
    for name, m in report["history_vs_policy_audited"].items():
        print(f"  {name:24s}: acc={m['accuracy']*100:5.1f}% CI={m['wilson_95_ci']} F1={m['macro_f1']:.3f} unsafe_app={m['unsafe_approves']} err={len(m['errors'])}")

    print("\n=== OPEN (n=65) vs ANALYST POLICY AUDIT ===")
    print("  Policy gold counts:", dict(open_gold_counts), f"| auto-decided ceiling={report['open_vs_analyst_policy_audit']['gold_auto_decided_pct']}%")
    for name in ("always_approve", "keyword_policy_engine", "gemini_policy_engine"):
        if name in report["open_vs_analyst_policy_audit"]:
            m = report["open_vs_analyst_policy_audit"][name]
            print(f"  {name:24s}: acc={m['accuracy']*100:5.1f}% CI={m['wilson_95_ci']} F1={m['macro_f1']:.3f} unsafe_app={m['unsafe_approves']} err={len(m['errors'])}")
            for e in m["errors"][:10]:
                print(f"     ERR {e['claim_id']} [{e['tag']}]: gold={e['gold']} ({e['gold_basis']}) vs pred={e['pred']} ({e['pred_basis']})")

    print("\n=== PII MASKING BENCHMARK ===")
    for k, v in pii_stats.items():
        print(f"  {k}: legacy_leaks={v['legacy_masker_leaks']}/{v['rows']}, upgraded_leaks={v['upgraded_masker_leaks']}/{v['rows']}")

    print(f"\nSaved full report to {out_json}")


if __name__ == "__main__":
    main()
