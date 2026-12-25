"""PII masking and pre-flight leak detection for claim descriptions.

Data Handling Note (2 Nov 2026):
Customer names and contact details must never be sent to any external AI
service, including details typed inside free-text claim descriptions.
"""

from __future__ import annotations

import re

# Matches email addresses
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Matches phone numbers (7+ digits, including 555-0143, UK/US/international)
# Uses negative lookbehind/lookahead so ISO dates (2026-07-15) are not matched.
_PHONE_RE = re.compile(
    r"(?<!\w)(?<!\d[-/])"
    r"(?:\+\d{1,3}[\s().-]?)?"
    r"(?:\(\d{2,4}\)[\s.-]?)?"
    r"(?!\d{4}-\d{2}-\d{2}\b)"
    r"\d{3,5}[\s().-]\d{3,4}(?:[\s().-]\d{2,4})?"
    r"(?!\w)"
)

# Matches long unbroken numeric phone strings (e.g. 07700900123 or +447700900123)
_RAW_PHONE_RE = re.compile(r"(?<!\w)\+?\d{9,15}(?!\w)")

# Matches explicitly labelled addresses
_LABELLED_ADDRESS_RE = re.compile(
    r"(?i)\b(address|home address|delivery address|shipping address|postal address)"
    r"\s*[:=]\s*[^;\n]+"
)

# Matches explicitly labelled names
_LABELLED_NAME_RE = re.compile(
    r"(?i)\b(customer name|recipient name|sender name|full name|name)"
    r"\s*[:=]\s*[A-Za-z][A-Za-z' -]{1,50}"
)

# Matches email-style sign-offs followed by a name (1 to 3 capitalized tokens)
_SIGNOFF_RE = re.compile(
    r"(?i)\b((?:kind |warm |best )?regards|thanks|thank you|sincerely|cheers|best wishes|yours truly)"
    r"(\s*,?\s+)([A-Z][a-zA-Z'’-]+(?:\s+[A-Z][a-zA-Z'’-]+){0,2})"
)

# Simple street address pattern (e.g. "12 High Street", "45 Oak Ave")
_STREET_RE = re.compile(
    r"\b\d{1,5}\s+[A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+)?\s+"
    r"(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|Close|Way|Boulevard|Blvd|Court|Ct)\b\.?"
)

# Matches common contact intros followed by digits/words
_EMAIL_OR_CALL_RE = re.compile(
    r"(?i)\b(?:call|ring|text|sms|phone|tel|reach(?:\s+me)?\s+(?:at|on))\s*[:=]?\s*"
    r"(?:\+?[\d][\d\s().-]{6,}\d)\b"
)

# Known sign-off name guard words so we never mask ordinary phrases like "Thanks anyway"
_NON_NAME_WORDS = {
    "again", "all", "anyway", "everyone", "for", "in", "much", "please",
    "so", "team", "the", "to", "very", "you", "advance",
}


def _mask_known_name(text: str, customer_name: str | None) -> str:
    """Mask exact occurrences of the row's customer_name (full name and safe parts)."""
    if not customer_name or not isinstance(customer_name, str):
        return text

    clean = customer_name.strip()
    if not clean:
        return text

    # Full name first (case-insensitive, word boundary)
    pattern = re.compile(rf"(?i)(?<!\w){re.escape(clean)}(?!\w)")
    text = pattern.sub("[NAME]", text)

    # Also mask multi-character surname / first name tokens when clearly capitalized
    # or appearing right after a sign-off/label, without colliding with short words.
    for token in re.split(r"\s+", clean):
        if len(token) >= 4:
            # Case-sensitive match on exact token to avoid touching lowercase English words
            # (e.g. "Rowe" vs "row", "Castell" vs "castle")
            tok_pattern = re.compile(rf"(?<!\w){re.escape(token)}(?!\w)")
            text = tok_pattern.sub("[NAME]", text)

    return text


def mask_personal_information(text: str, customer_name: str | None = None) -> str:
    """Mask personal information before external AI processing.

    Masks:
    - Exact customer name from the structured record (full name + >=4-char name tokens)
    - Email addresses
    - Phone numbers (including 7-digit North American 555-0143 style numbers)
    - Labelled addresses and names
    - Email-style sign-off names (e.g. 'Regards, Ash Moreau')
    - Simple street addresses
    """
    if not isinstance(text, str):
        return ""

    # 1. Known customer name from structured row
    text = _mask_known_name(text, customer_name)

    # 2. Email addresses
    text = _EMAIL_RE.sub("[EMAIL]", text)

    # 3. Phone numbers (explicit contact phrases first, then general patterns)
    text = _EMAIL_OR_CALL_RE.sub(
        lambda m: re.sub(r"\+?[\d][\d\s().-]{6,}\d", "[PHONE]", m.group(0)),
        text,
    )
    text = _PHONE_RE.sub("[PHONE]", text)
    text = _RAW_PHONE_RE.sub("[PHONE]", text)

    # 4. Labelled addresses and street addresses
    text = _LABELLED_ADDRESS_RE.sub(r"\1: [ADDRESS]", text)
    text = _STREET_RE.sub("[ADDRESS]", text)

    # 5. Labelled customer/recipient/sender names
    text = _LABELLED_NAME_RE.sub(r"\1: [NAME]", text)

    # 6. Sign-offs such as "Regards, Jane Doe" (even if different from customer_name)
    def _replace_signoff(match: re.Match[str]) -> str:
        greeting, sep, candidate = match.group(1), match.group(2), match.group(3)
        first_word = candidate.split()[0].lower()
        if first_word in _NON_NAME_WORDS:
            return match.group(0)
        return f"{greeting}{sep}[NAME]"

    text = _SIGNOFF_RE.sub(_replace_signoff, text)

    # Collapse repeated adjacent [NAME] tokens
    text = re.sub(r"\[NAME\](?:\s+\[NAME\])+", "[NAME]", text)

    return text


def find_potential_pii(text: str, customer_name: str | None = None) -> list[str]:
    """Return a list of potential PII leak categories still present in text.

    Used as a fail-closed gate before calling any external LLM.
    """
    findings: list[str] = []
    if not isinstance(text, str):
        return findings

    if customer_name and isinstance(customer_name, str) and customer_name.strip():
        clean = customer_name.strip()
        if re.search(rf"(?i)(?<!\w){re.escape(clean)}(?!\w)", text):
            findings.append("customer_name")

    if _EMAIL_RE.search(text):
        findings.append("email")

    if _PHONE_RE.search(text) or _RAW_PHONE_RE.search(text):
        findings.append("phone")

    if _STREET_RE.search(text):
        findings.append("street_address")

    return findings
