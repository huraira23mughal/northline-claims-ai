"""End-to-end processing for a single parcel claim.

Pipeline flow:
1. Mask PII (using exact customer_name + regexes for emails, phones, addresses, sign-offs)
2. Fail-closed PII leak gate (never sends unmasked PII to external AI)
3. Extract structured facts with LLM (or supplied pluggable extractor)
4. Apply deterministic policy engine (policy_rules.decide_claim)
"""

from __future__ import annotations

from datetime import date
from typing import Any, Callable

from fact_extractor import extract_claim_facts
from policy_rules import decide_claim, make_result
from privacy import find_potential_pii, mask_personal_information
from security import (
    detect_fraud_indicators,
    sanitize_text_for_llm,
    validate_claim_row,
    verify_ai_facts,
)


def build_trusted_records(claim: dict[str, Any]) -> dict[str, Any]:
    """Select only non-identifying structured fields needed for fact extraction."""
    return {
        "expected_on": claim.get("expected_on"),
        "delivered_on": claim.get("delivered_on"),
        "weight_kg": claim.get("weight_kg"),
        "declared_value": claim.get("declared_value"),
        "photo_attached": claim.get("photo_attached"),
    }


def process_one_claim(
    claim: dict[str, Any],
    is_duplicate: bool,
    duplicate_of: str | None = None,
    pii_checked: bool = True,
    decision_date: date | None = None,
    facts_fn: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    return_audit: bool = False,
) -> dict[str, Any]:
    """Process one claim through masking, leak gating, extraction, and policy rules."""
    raw_text = str(claim.get("claim_text", "") or "")
    customer_name = claim.get("customer_name")
    customer_name_str = str(customer_name) if customer_name is not None else None

    # 1. Validate structured claim row bounds/formats
    row_issues = validate_claim_row(claim)
    if row_issues:
        decision = make_result(
            "ESCALATE",
            "Claims Policy v3, Section 6",
            f"Input validation flagged invalid record field(s): {', '.join(row_issues)}. "
            "Human verification is required.",
        )
        return _pack(decision, "[INVALID_ROW]", None, [], row_issues, return_audit)

    # 2. Sanitize text and mask PII before any external AI processing.
    sanitized_text = sanitize_text_for_llm(raw_text)
    masked_text = mask_personal_information(sanitized_text, customer_name=customer_name_str)
    fraud_flags = detect_fraud_indicators(claim, is_duplicate=is_duplicate, raw_text=sanitized_text)

    if not pii_checked:
        decision = make_result(
            "ESCALATE",
            "Data Handling Note, 2 November 2026",
            "Privacy masking check is disabled. Claim escalated to avoid sending PII to an external AI.",
        )
        return _pack(decision, masked_text, None, fraud_flags, [], return_audit)

    # 3. Fail-closed gate: block external call if obvious PII remains.
    leaks = find_potential_pii(masked_text, customer_name=customer_name_str)
    if leaks:
        decision = make_result(
            "ESCALATE",
            "Data Handling Note, 2 November 2026",
            f"Automated PII masking flagged potential remaining {', '.join(leaks)}. "
            "Escalated instead of sending to external AI.",
        )
        return _pack(decision, masked_text, None, fraud_flags, ["pii_leak_blocked"], return_audit)

    trusted_records = build_trusted_records(claim)

    try:
        if facts_fn is not None:
            raw_facts = dict(facts_fn(masked_text, trusted_records))
        else:
            raw_facts = dict(
                extract_claim_facts(
                    claim_text=masked_text,
                    trusted_records=trusted_records,
                    pii_checked=True,
                )
            )
    except Exception as error:
        decision = make_result(
            "ESCALATE",
            "Claims Policy v3, Section 6",
            f"Automated fact extraction failed ({type(error).__name__}). "
            "Human review is required.",
        )
        return _pack(decision, masked_text, None, fraud_flags, ["extraction_error"], return_audit)

    # 4. AI response verification + deterministic safety overrides (injection/loss conflict/PII in summary)
    facts, verify_notes = verify_ai_facts(
        raw_facts,
        masked_text=masked_text,
        trusted_records=trusted_records,
        customer_name=customer_name_str,
    )

    # 5. Deterministic duplicate flag always computed by Python, never by the LLM.
    facts["is_duplicate"] = bool(is_duplicate)
    facts["duplicate_of"] = duplicate_of

    decision = decide_claim(claim, facts, decision_date=decision_date)
    return _pack(decision, masked_text, facts, fraud_flags, verify_notes, return_audit)


def _pack(
    decision: dict[str, Any],
    masked_text: str,
    facts: dict[str, Any] | None,
    fraud_flags: list[str],
    verify_notes: list[str],
    return_audit: bool,
) -> dict[str, Any]:
    if not return_audit:
        return decision
    return {
        "decision": decision,
        "masked_text": masked_text,
        "facts": facts,
        "fraud_flags": fraud_flags,
        "verification_notes": verify_notes,
    }
