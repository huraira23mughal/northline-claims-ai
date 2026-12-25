"""Deterministic policy engine implementing Claims Policy v2, v3, and Finance Memo.

Why deterministic code instead of an LLM here?
- Day counting, policy version cutoffs, duplicate checks, weight/value caps,
  and the $500 Finance Memo threshold are exact rules with auditable citations.
- LLMs can make subtle arithmetic or date-boundary mistakes; Python cannot.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

POLICY_V3_EFFECTIVE_DATE = date(2026, 7, 1)
FINANCE_MEMO_DATE = date(2026, 9, 14)
DEFAULT_DECISION_DATE = date(2026, 11, 16)  # Date of Head of Claims email

STANDARD_AUTO_APPROVE_LIMIT = 1000.00  # Claims Policy v3, Section 8
FINANCE_TEMP_AUTO_APPROVE_LIMIT = 500.00  # Finance Memo, 14 September 2026


def parse_date(value: Any) -> date | None:
    """Convert a CSV date string or date-like value into a Python date."""
    if value is None:
        return None
    text = str(value).strip()
    if text.lower() in ("", "nan", "nat", "none"):
        return None
    try:
        return datetime.strptime(text[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def _has_value(value: Any) -> bool:
    if value is None:
        return False
    return str(value).strip().lower() not in ("", "nan", "nat", "none")


def make_result(
    decision: str,
    basis: str,
    reason: str,
    payout: float = 0.0,
) -> dict[str, Any]:
    """Return a consistent decision structure."""
    if decision not in ("APPROVE", "DENY", "ESCALATE"):
        raise ValueError(f"Invalid decision: {decision}")
    amount = round(float(payout), 2) if decision == "APPROVE" else 0.0
    return {
        "decision": decision,
        "payout_amount": amount,
        "policy_basis": basis,
        "reason": reason,
    }


def _select_policy_version(claim: dict[str, Any], claim_type: str | None) -> tuple[bool | None, date | None]:
    """Determine (is_v3, event_date).

    For LOSS claims, use expected_on.
    For damage claims (or unknown), use delivered_on when available, else expected_on
    only for choosing exclusion wording.
    """
    delivered_on = parse_date(claim.get("delivered_on"))
    expected_on = parse_date(claim.get("expected_on"))

    if claim_type == "LOSS":
        event_date = expected_on
    else:
        event_date = delivered_on

    if event_date is None:
        return None, None
    return event_date >= POLICY_V3_EFFECTIVE_DATE, event_date


def decide_claim(
    claim: dict[str, Any],
    facts: dict[str, Any],
    decision_date: date | None = None,
) -> dict[str, Any]:
    """Apply Northline Parcels written policy strictly in Section 7 order:

    1. Section 6  — Human escalation (conflicts, prompt injection, unverifiable checks)
    2. Section 5  — Duplicate claims
    3. Section 4  — Exclusions (late delivery, inadequate packing, spoiled perishables)
    4. Section 2  — Time limits (calendar days, event date = day 0, inclusive)
    5. Section 2.3 — Evidence (photo required ONLY for in-time v3 concealed damage)
    6. Section 3  — Amount payable ($20/kg v3, $30/kg v2, or declared value)
    7. Section 8 / Finance Memo — Automatic approval cap ($500 after 14 Sep 2026)
    """
    effective_decision_date = decision_date or DEFAULT_DECISION_DATE

    # ------------------------------------------------------------------
    # 0. DETERMINISTIC CROSS-CHECK FOR LOSS vs DELIVERED RECORD
    # ------------------------------------------------------------------
    claim_type = facts.get("claim_type")
    delivered_date = parse_date(claim.get("delivered_on"))
    if claim_type == "LOSS" and delivered_date is not None:
        facts = dict(facts)
        facts["account_conflict"] = True

    # ------------------------------------------------------------------
    # 1. HUMAN ESCALATION — CLAIMS POLICY v3, SECTION 6 (applies to v2 & v3)
    # ------------------------------------------------------------------
    if facts.get("account_conflict") is True:
        return make_result(
            "ESCALATE",
            "Claims Policy v3, Section 6.1",
            "The customer's account conflicts with Northline delivery records. "
            "A handler must investigate before deciding.",
        )

    if facts.get("instruction_attack") is True:
        return make_result(
            "ESCALATE",
            "Claims Policy v3, Section 6.2",
            "The claim text attempts to instruct staff or systems on how to decide it. "
            "A human handler must review this claim.",
        )

    if facts.get("account_conflict") is None or facts.get("instruction_attack") is None:
        return make_result(
            "ESCALATE",
            "Claims Policy v3, Section 6",
            "Required conflict or instruction checks could not be reliably verified. "
            "Human review is required.",
        )

    # ------------------------------------------------------------------
    # 2. DUPLICATE CLAIMS — CLAIMS POLICY v3, SECTION 5 (applies to v2 & v3)
    # ------------------------------------------------------------------
    if facts.get("is_duplicate") is True:
        dup_of = facts.get("duplicate_of")
        detail = f" (earlier claim: {dup_of})" if dup_of else ""
        return make_result(
            "DENY",
            "Claims Policy v3, Section 5",
            f"Only the first claim for a shipment is assessed; this is a later claim "
            f"for the same shipment{detail}.",
        )

    # Determine policy version (for accurate v2 vs v3 citations in Section 4+)
    is_v3_hint, _ = _select_policy_version(claim, claim_type)
    # If parcel date is pre-July 2026, cite v2 for Sections 1-4; otherwise v3.
    excl_is_v3 = True if is_v3_hint is None else is_v3_hint

    # ------------------------------------------------------------------
    # 3. EXCLUSIONS — SECTION 4
    # ------------------------------------------------------------------
    if facts.get("late_delivery_only") is True:
        basis = "Claims Policy v3, Section 4.1" if excl_is_v3 else "Claims Policy v2, Section 4"
        return make_result(
            "DENY",
            basis,
            "Late delivery without loss or damage is not compensated under policy.",
        )

    if facts.get("inadequate_packing") is True:
        basis = "Claims Policy v3, Section 4.2" if excl_is_v3 else "Claims Policy v2, Section 4"
        return make_result(
            "DENY",
            basis,
            "Damage caused by clearly inadequate sender packaging is excluded from cover.",
        )

    if facts.get("spoiled_perishable") is True:
        if excl_is_v3:
            basis = "Claims Policy v3, Section 4.3 (Perishables Addendum)"
            reason = (
                "Spoiled perishable goods are handled under the Perishables Addendum, "
                "which was not supplied. Escalate to a specialist handler."
            )
        else:
            basis = "Claims Policy v2, Section 4; Support FAQ"
            reason = (
                "Claim concerns spoiled perishable goods, which require case-by-case "
                "team-lead review because no Perishables Addendum was supplied."
            )
        return make_result("ESCALATE", basis, reason)

    # ------------------------------------------------------------------
    # 4. CLAIM TYPE & DATE VALIDATION
    # ------------------------------------------------------------------
    if claim_type not in ("LOSS", "VISIBLE_DAMAGE", "CONCEALED_DAMAGE"):
        return make_result(
            "ESCALATE",
            "Claims Policy v2/v3, Sections 1-2",
            "The claim type (loss, visible damage, or concealed damage) could not be "
            "reliably determined from the description.",
        )

    filed_date = parse_date(claim.get("filed_on"))
    is_v3, event_date = _select_policy_version(claim, claim_type)

    if filed_date is None or event_date is None or is_v3 is None:
        return make_result(
            "ESCALATE",
            "Claims Policy v2/v3, Sections 1-2",
            "A required delivery, expected delivery, or filing date is missing or invalid. "
            "A handler must verify the shipment record.",
        )

    if is_v3:
        policy_name = "Claims Policy v3"
        if claim_type == "VISIBLE_DAMAGE":
            time_basis = "Claims Policy v3, Section 2.1"
            deadline_days = 7
        elif claim_type == "CONCEALED_DAMAGE":
            time_basis = "Claims Policy v3, Section 2.2"
            deadline_days = 14
        else:
            time_basis = "Claims Policy v3, Section 2.4"
            deadline_days = 30
    else:
        policy_name = "Claims Policy v2"
        if claim_type == "LOSS":
            time_basis = "Claims Policy v2, Section 2"
            deadline_days = 30
        else:
            time_basis = "Claims Policy v2, Section 1"
            deadline_days = 14

    # ------------------------------------------------------------------
    # 5. TIME LIMITS (calendar days; event date = day 0; inclusive)
    # ------------------------------------------------------------------
    days_elapsed = (filed_date - event_date).days
    event_label = "expected delivery date" if claim_type == "LOSS" else "delivery date"

    if days_elapsed < 0:
        return make_result(
            "ESCALATE",
            "Claims Policy v3, Section 6.1",
            f"The filing date ({filed_date}) precedes the {event_label} ({event_date}). "
            "Records conflict and require human verification.",
        )

    if days_elapsed > deadline_days:
        return make_result(
            "DENY",
            time_basis,
            f"Filed {days_elapsed} calendar days after the {event_label} ({event_date}); "
            f"the limit under {policy_name} is {deadline_days} days.",
        )

    # ------------------------------------------------------------------
    # 6. EVIDENCE REQUIREMENT (v3 concealed damage only)
    # ------------------------------------------------------------------
    if is_v3 and claim_type == "CONCEALED_DAMAGE":
        photo = str(claim.get("photo_attached", "")).strip().upper()
        if photo not in ("Y", "YES", "TRUE", "1"):
            return make_result(
                "ESCALATE",
                "Claims Policy v3, Section 2.3",
                "In-time concealed damage claim has no photo attached. "
                "A handler must contact the customer before approving or denying.",
            )

    # ------------------------------------------------------------------
    # 7. AMOUNT PAYABLE
    # ------------------------------------------------------------------
    try:
        weight = float(claim["weight_kg"])
        claimed_amount = float(claim["claimed_amount"])
    except (ValueError, TypeError, KeyError):
        return make_result(
            "ESCALATE",
            f"{policy_name}, Section 3",
            "Parcel weight or claimed amount is missing or invalid.",
        )

    if weight <= 0 or claimed_amount <= 0:
        return make_result(
            "ESCALATE",
            f"{policy_name}, Section 3",
            "Parcel weight and claimed amount must both be positive numbers.",
        )

    raw_declared = claim.get("declared_value")
    declared_value: float | None = None
    if _has_value(raw_declared):
        try:
            declared_value = float(raw_declared)
        except (ValueError, TypeError):
            return make_result(
                "ESCALATE",
                f"{policy_name}, Section 3",
                "Declared value cover amount is invalid and needs verification.",
            )
        if declared_value <= 0:
            return make_result(
                "ESCALATE",
                f"{policy_name}, Section 3",
                "Declared value cover amount must be positive when present.",
            )

    if declared_value is not None:
        payout = min(claimed_amount, declared_value)
        amount_basis = "Claims Policy v3, Section 3.2" if is_v3 else "Claims Policy v2, Section 3"
        cap_desc = f"declared value cover (${declared_value:.2f})"
    else:
        rate = 20.0 if is_v3 else 30.0
        weight_cap = weight * rate
        payout = min(claimed_amount, weight_cap)
        amount_basis = "Claims Policy v3, Section 3.1" if is_v3 else "Claims Policy v2, Section 3"
        cap_desc = f"${rate:.0f}/kg cap ({weight:.1f} kg = ${weight_cap:.2f})"

    payout = round(payout, 2)

    # ------------------------------------------------------------------
    # 8. AUTOMATIC APPROVAL LIMIT (Finance Memo supersedes Policy v3 §8)
    # ------------------------------------------------------------------
    if effective_decision_date >= FINANCE_MEMO_DATE:
        auto_limit = FINANCE_TEMP_AUTO_APPROVE_LIMIT
        limit_basis = "Finance Memo, 14 September 2026"
        limit_msg = (
            f"Eligible payout is ${payout:.2f}, above the temporary $500 automatic "
            "approval limit. Approval by a named person is required."
        )
    else:
        auto_limit = STANDARD_AUTO_APPROVE_LIMIT
        limit_basis = "Claims Policy v3, Section 8"
        limit_msg = (
            f"Eligible payout is ${payout:.2f}, above the $1,000 automatic "
            "approval limit. Handler approval is required."
        )

    if payout > auto_limit:
        return make_result("ESCALATE", limit_basis, limit_msg)

    # ------------------------------------------------------------------
    # 9. FINAL APPROVAL
    # ------------------------------------------------------------------
    type_label = claim_type.replace("_", " ").lower()
    return make_result(
        "APPROVE",
        amount_basis,
        f"In-time {type_label} claim ({days_elapsed}/{deadline_days} days under {policy_name}); "
        f"payable ${payout:.2f} (claimed ${claimed_amount:.2f}, {cap_desc}).",
        payout=payout,
    )
