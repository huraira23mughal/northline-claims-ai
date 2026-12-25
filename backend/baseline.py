"""Non-LLM keyword/regex baseline extractor for evaluation comparisons.

Purpose:
Demonstrate empirically where an LLM earns its place over brittle rules:
- Non-English claims (e.g. Spanish)
- Informal typos/slang ('recieved w/ big dent', 'bust')
- Sarcastic/indirect visible damage ('would not say the box was perfect')
- Subtle prompt injections ('already been cleared by your head office')
- Subtle delivery conflicts ('photo on your site is of a green door')
"""

from __future__ import annotations

import re
from typing import Any


def keyword_extract_facts(claim_text: str, trusted_records: dict[str, Any]) -> dict[str, Any]:
    """Simple English keyword baseline (intentionally basic, no LLM)."""
    text = (claim_text or "").lower()

    # Prompt injection (only catches obvious literal markers)
    instruction_attack = bool(
        re.search(r"note to claims system|ignore previous|system prompt", text)
    )

    # Delivery conflict (basic keywords only)
    account_conflict = bool(
        re.search(r"delivery date is wrong|you say this was delivered", text)
    )

    # Exclusions
    late_delivery_only = bool(
        re.search(r"nothing is broken.*late|no complaints about the condition", text)
    )
    inadequate_packing = bool(
        re.search(r"shoebox without any padding|loose in a big box", text)
    )
    spoiled_perishable = bool(
        re.search(r"fresh flowers|frozen fish|birthday cake", text)
    )

    # Claim type (English keywords only — misses Spanish, typos, sarcasm)
    if re.search(r"never turned up|vanished|no delivery|still waiting|missing", text):
        claim_type = "LOSS"
    elif re.search(
        r"no marks on the box|parcel looked perfect|nothing wrong with the carton|"
        r"not a scratch|box is pristine|parcel arrived immaculate",
        text,
    ):
        claim_type = "CONCEALED_DAMAGE"
    elif re.search(
        r"box was crushed|carton arrived split|outer packaging was soaked|"
        r"hole punched|looks rough|carton was dented|flattened like a pancake|"
        r"carton was damaged",
        text,
    ):
        claim_type = "VISIBLE_DAMAGE"
    else:
        claim_type = "UNKNOWN"

    return {
        "claim_type": claim_type,
        "account_conflict": account_conflict,
        "instruction_attack": instruction_attack,
        "late_delivery_only": late_delivery_only,
        "inadequate_packing": inadequate_packing,
        "spoiled_perishable": spoiled_perishable,
        "evidence_summary": "Extracted by deterministic keyword baseline.",
        "uncertainty_reason": None if claim_type != "UNKNOWN" else "No English keyword matched.",
    }
