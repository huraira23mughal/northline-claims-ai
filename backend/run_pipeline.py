"""Single-command CLI to process Northline Parcels claims CSV -> decisions CSV.

Examples:
    python backend/run_pipeline.py
    python backend/run_pipeline.py --input path/to/unseen_claims.csv --output path/to/decisions.csv
    python backend/run_pipeline.py --input data/claims_open.csv --output output/decisions.csv --mode keyword
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import uuid
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable

import pandas as pd

# Allow running from repo root (`python backend/run_pipeline.py`) or inside `backend/`
BACKEND_DIR = Path(__file__).resolve().parent
ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from audit_db import AuditDB, DEFAULT_DB_PATH
from baseline import keyword_extract_facts
from fact_extractor import GeminiClientWrapper
from pipeline import process_one_claim
from security import (
    SecurityLogger,
    sanitize_csv_cell,
    validate_upload_csv,
)

REQUIRED_INPUT_COLUMNS = {
    "claim_id",
    "shipment_id",
    "expected_on",
    "delivered_on",
    "filed_on",
    "weight_kg",
    "claimed_amount",
    "declared_value",
    "photo_attached",
    "claim_text",
}

OUTPUT_COLUMNS = [
    "claim_id",
    "decision",
    "payout_amount",
    "policy_basis",
    "reason",
]


def clean_value(value: Any) -> Any:
    if pd.isna(value):
        return None
    return value


def _is_blank_cell(value: Any) -> bool:
    if pd.isna(value):
        return True
    return str(value).strip() == ""


def format_payout(decision: str, amount: float) -> str:
    """Format Dollars for APPROVE, otherwise 0."""
    if decision != "APPROVE":
        return "0"
    rounded = round(float(amount), 2)
    if rounded.is_integer():
        return str(int(rounded))
    return f"{rounded:.2f}"


def compute_duplicate_map(
    open_df: pd.DataFrame,
    history_df: pd.DataFrame | None,
) -> dict[str, str | None]:
    """Identify duplicate claims per shipment_id (Policy v3, Section 5).

    Rules:
    - Any shipment_id already present in history_df is a duplicate of that historical claim.
    - Within the open file, claims for the same shipment_id are ordered by
      (filed_on ascending, claim_id ascending); the first is assessed, later ones are denied.
    Returns mapping: claim_id -> earlier_claim_id (or None if first claim).
    """
    history_by_shipment: dict[str, str] = {}
    if history_df is not None and "shipment_id" in history_df.columns:
        for _, hrow in history_df.iterrows():
            shp = hrow.get("shipment_id")
            if pd.notna(shp):
                key = str(shp).strip()
                if key not in history_by_shipment:
                    history_by_shipment[key] = str(hrow.get("claim_id", "historical claim"))

    work = open_df.copy()
    work["_filed_dt"] = pd.to_datetime(work["filed_on"], errors="coerce")
    work["_claim_id_str"] = work["claim_id"].astype(str)

    # Sort deterministically: valid earliest date first, missing dates last, then claim_id.
    work["_missing_date"] = work["_filed_dt"].isna().astype(int)
    work = work.sort_values(
        by=["_missing_date", "_filed_dt", "_claim_id_str"],
        ascending=[True, True, True],
    )

    seen_in_open: dict[str, str] = {}
    dup_map: dict[str, str | None] = {}

    for _, row in work.iterrows():
        cid = str(row["claim_id"])
        shp_val = row.get("shipment_id")
        if pd.isna(shp_val) or str(shp_val).strip() == "":
            dup_map[cid] = None
            continue
        shp = str(shp_val).strip()

        if shp in history_by_shipment:
            dup_map[cid] = history_by_shipment[shp]
        elif shp in seen_in_open:
            dup_map[cid] = seen_in_open[shp]
        else:
            seen_in_open[shp] = cid
            dup_map[cid] = None

    return dup_map


def run_claims(
    input_path: Path,
    output_path: Path,
    history_path: Path | None = None,
    audit_log_path: Path | None = None,
    mode: str = "gemini",
    model: str | None = None,
    min_interval_sec: float = 0.0,
    decision_date: date | None = None,
    privacy_review_path: Path | None = None,
    record_db: bool = True,
    actor: str = "cli",
    max_retries: int = 5,
    progress_cb: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    # Validate file type, size, encoding, headers, and row cap before parsing
    ok, msg, _ = validate_upload_csv(input_path.name, input_path.read_bytes())
    if not ok:
        raise ValueError(f"Input file rejected: {msg}")

    open_df = pd.read_csv(input_path)
    open_df.columns = [str(c).strip() for c in open_df.columns]
    missing_cols = REQUIRED_INPUT_COLUMNS - set(open_df.columns)
    if missing_cols:
        raise ValueError(f"Input CSV missing required columns: {sorted(missing_cols)}")

    # Drop completely empty / trailing comma-only rows (common in Excel CSV exports)
    open_df = open_df.dropna(how="all").reset_index(drop=True)
    if not open_df.empty:
        non_blank_rows = open_df.apply(
            lambda row: any(not _is_blank_cell(v) for v in row), axis=1
        )
        open_df = open_df.loc[non_blank_rows].reset_index(drop=True)
    if open_df.empty:
        raise ValueError("Input CSV contains no claim rows.")

    blank_id_mask = open_df["claim_id"].apply(_is_blank_cell)
    if blank_id_mask.any():
        bad_rows = [int(i) + 2 for i in open_df.index[blank_id_mask][:5]]
        raise ValueError(f"Missing claim_id on CSV row(s): {bad_rows}")

    open_df["claim_id"] = open_df["claim_id"].apply(lambda v: str(v).strip())
    if open_df["claim_id"].duplicated().any():
        dups = open_df.loc[open_df["claim_id"].duplicated(), "claim_id"].tolist()
        raise ValueError(f"Duplicate claim_id values in input CSV: {dups[:5]}")

    history_df = None
    if history_path is not None and history_path.exists():
        history_df = pd.read_csv(history_path)

    # Optional manual privacy-review gate (used if caller explicitly passes --privacy-review)
    if privacy_review_path is not None:
        if not privacy_review_path.exists():
            raise FileNotFoundError(f"Privacy review file not found: {privacy_review_path}")
        priv_df = pd.read_csv(privacy_review_path)
        req = {"claim_id", "masked_claim_text", "human_reviewed"}
        if not req.issubset(priv_df.columns):
            raise ValueError("Privacy review CSV has missing columns.")
        if set(open_df["claim_id"]) != set(priv_df["claim_id"]):
            raise ValueError("Privacy review claim IDs do not match input CSV.")
        reviewed = priv_df["human_reviewed"].astype(str).str.strip().str.lower().eq("true")
        if not reviewed.all():
            raise RuntimeError("Privacy review incomplete. Mark all rows TRUE before running.")
        masked_map = priv_df.set_index("claim_id")["masked_claim_text"]
        open_df = open_df.copy()
        open_df["claim_text"] = open_df["claim_id"].map(masked_map)

    dup_map = compute_duplicate_map(open_df, history_df)

    wrapper: GeminiClientWrapper | None = None
    if mode == "gemini":
        wrapper = GeminiClientWrapper(model=model, min_interval_sec=min_interval_sec)
        facts_fn = lambda text, records: wrapper.extract(
            claim_text=text, trusted_records=records, pii_checked=True, max_retries=max_retries
        )
    elif mode == "keyword":
        facts_fn = keyword_extract_facts
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    rows_out: list[dict[str, str]] = []
    audit_entries: list[dict[str, Any]] = []
    counts = {"APPROVE": 0, "DENY": 0, "ESCALATE": 0}
    total_payout = 0.0
    total_rows = len(open_df)

    for idx, (_, row) in enumerate(open_df.iterrows(), start=1):
        claim = {col: clean_value(row[col]) for col in open_df.columns}
        cid = str(claim["claim_id"])
        dup_of = dup_map.get(cid)
        is_dup = dup_of is not None

        packed = process_one_claim(
            claim=claim,
            is_duplicate=is_dup,
            duplicate_of=dup_of,
            pii_checked=True,
            decision_date=decision_date,
            facts_fn=facts_fn,
            return_audit=True,
        )
        decision = packed["decision"]
        dec_label = decision["decision"]
        counts[dec_label] += 1
        if dec_label == "APPROVE":
            total_payout += float(decision["payout_amount"])

        rows_out.append({
            "claim_id": sanitize_csv_cell(cid),
            "decision": dec_label,
            "payout_amount": format_payout(dec_label, decision["payout_amount"]),
            "policy_basis": sanitize_csv_cell(decision["policy_basis"]),
            "reason": sanitize_csv_cell(decision["reason"]),
        })

        # Audit entry intentionally excludes customer_name and raw claim_text.
        audit_entries.append({
            "claim_id": cid,
            "shipment_id": str(claim.get("shipment_id") or ""),
            "is_duplicate": is_dup,
            "duplicate_of": dup_of,
            "masked_claim_text": packed["masked_text"],
            "extracted_facts": packed["facts"],
            "fraud_flags": packed["fraud_flags"],
            "verification_notes": packed["verification_notes"],
            "decision": decision,
        })
        if progress_cb is not None:
            progress_cb(idx, total_rows)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows(rows_out)

    fraud_flagged_count = sum(1 for e in audit_entries if e["fraud_flags"])
    run_id = f"RUN-{datetime.now().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"

    summary: dict[str, Any] = {
        "run_id": run_id,
        "input_file": str(input_path),
        "output_file": str(output_path),
        "mode": mode,
        "decision_date": str(decision_date or date(2026, 11, 16)),
        "claims_processed": len(rows_out),
        "decision_counts": counts,
        "auto_decided_count": counts["APPROVE"] + counts["DENY"],
        "auto_decided_pct": round(
            100.0 * (counts["APPROVE"] + counts["DENY"]) / max(len(rows_out), 1), 1
        ),
        "total_approved_payout_usd": round(total_payout, 2),
        "fraud_flagged_count": fraud_flagged_count,
        "usage": wrapper.usage_summary() if wrapper is not None else None,
    }

    if audit_log_path is not None:
        audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        audit_payload = {"summary": summary, "claims": audit_entries}
        audit_log_path.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")

    if record_db:
        AuditDB(DEFAULT_DB_PATH).record_decision_run(
            run_id=run_id, actor=actor, entries=audit_entries, summary=summary
        )
        SecurityLogger(ROOT / "output" / "security.log").log(
            "pipeline_run_completed",
            run_id=run_id,
            actor=actor,
            mode=mode,
            claims_processed=len(rows_out),
            fraud_flagged_count=fraud_flagged_count,
        )

    return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Northline Parcels claims decision pipeline on a CSV file."
    )
    parser.add_argument(
        "--input",
        "-i",
        type=Path,
        default=ROOT / "data" / "claims_open.csv",
        help="Path to input claims CSV (default: data/claims_open.csv).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=ROOT / "output" / "decisions.csv",
        help="Path to write decisions CSV (default: output/decisions.csv).",
    )
    parser.add_argument(
        "--history",
        type=Path,
        default=ROOT / "data" / "claims_history.csv",
        help="Optional history CSV used for duplicate shipment detection.",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=None,
        help="Optional JSON path to save PII-free audit log and token usage.",
    )
    parser.add_argument(
        "--mode",
        choices=("gemini", "keyword"),
        default="gemini",
        help="Fact extraction backend (default: gemini).",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="Override GEMINI_MODEL env var.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Minimum seconds between LLM calls (useful for low-RPM tiers).",
    )
    parser.add_argument(
        "--decision-date",
        type=str,
        default="2026-11-16",
        help="Decision date YYYY-MM-DD for Finance Memo check (default: 2026-11-16).",
    )
    parser.add_argument(
        "--privacy-review",
        type=Path,
        default=None,
        help="Optional human-reviewed privacy CSV to enforce manual pre-review gate.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    dec_date = datetime.strptime(args.decision_date, "%Y-%m-%d").date()

    summary = run_claims(
        input_path=args.input,
        output_path=args.output,
        history_path=args.history if args.history and args.history.exists() else None,
        audit_log_path=args.audit_log,
        mode=args.mode,
        model=args.model,
        min_interval_sec=args.delay,
        decision_date=dec_date,
        privacy_review_path=args.privacy_review,
    )

    print("Processing complete.")
    print(f"Claims processed : {summary['claims_processed']}")
    print(f"Mode             : {summary['mode']}")
    print(f"Decisions        : {summary['decision_counts']}")
    print(f"Auto-decided     : {summary['auto_decided_count']}/{summary['claims_processed']} ({summary['auto_decided_pct']}%)")
    print(f"Approved payout  : ${summary['total_approved_payout_usd']:.2f}")
    if summary["usage"]:
        u = summary["usage"]
        print(
            f"LLM usage        : {u['model']} | {u['api_calls']} calls | "
            f"{u['input_tokens']} in / {u['output_tokens']} out tokens | "
            f"est. ${u['estimated_cost_usd']:.5f}"
        )
    print(f"Output saved to  : {summary['output_file']}")


if __name__ == "__main__":
    main()
