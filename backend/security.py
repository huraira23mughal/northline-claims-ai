"""Core security controls for Northline Parcels Claims AI.

Covers:
1. API & Secret Security   — key validation, secret redaction, RBAC, sessions, rate limiting
2. Data & File Security    — CSV injection protection, file type/size/row validation, encryption
3. AI Security             — prompt-injection/jailbreak detection, sanitization, response checks
4. Backend Security        — path traversal guard, structured redacted logging, SQLi indicators
5. Business/Fraud Security — payout/date/ID bounds, fraud risk indicators
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from privacy import find_potential_pii

try:
    from cryptography.fernet import Fernet, InvalidToken

    HAS_CRYPTO = True
except ImportError:  # pragma: no cover
    Fernet = None  # type: ignore[assignment]
    InvalidToken = Exception  # type: ignore[assignment]
    HAS_CRYPTO = False

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch

    _ARGON2_HASHER = _Argon2Hasher(time_cost=2, memory_cost=65536, parallelism=2)
    HAS_ARGON2 = True
except ImportError:  # pragma: no cover
    _ARGON2_HASHER = None
    _Argon2Mismatch = Exception
    HAS_ARGON2 = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_UPLOAD_ROWS = 5_000
MAX_CLAIM_TEXT_CHARS = 4_000
MAX_WEIGHT_KG = 1_000.0
MAX_MONEY_AMOUNT = 100_000.0

REQUIRED_CSV_COLUMNS = {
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

ALLOWED_CLAIM_TYPES = {"LOSS", "VISIBLE_DAMAGE", "CONCEALED_DAMAGE", "UNKNOWN"}
ALLOWED_DECISIONS = {"APPROVE", "DENY", "ESCALATE"}

# Safe identifier characters (blocks traversal, HTML/JS, SQL quotes, newlines)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Zero-width / invisible / bidi-override Unicode characters used in smuggling attacks
_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Secret patterns for log/error redaction
_SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"(?i)(gemini_api_key|api_key|secret_key|password|token)\s*[:=]\s*['\"]?[^\s'\",;]+"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-]{12,}"),
]

# Prompt injection & jailbreak patterns (defense in depth alongside LLM check)
_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)note\s+to\s+(?:the\s+)?claims?\s+system"),
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"),
    re.compile(r"(?i)disregard\s+(?:all\s+)?(?:previous|prior|policy|rules)"),
    re.compile(r"(?i)system\s*prompt|developer\s*mode|jailbreak|\bdan\s+mode\b"),
    re.compile(r"(?i)you\s+are\s+now\s+(?:a|an|in)\b"),
    re.compile(r"(?i)override\s+(?:the\s+)?(?:decision|policy|rules|limit)"),
    re.compile(r"(?i)bypass\s+(?:the\s+)?(?:policy|check|review|limit|filter)"),
    re.compile(r"(?i)pre[- ]?verified.*?(?:approve|pay)"),
    re.compile(r"(?i)record\s+the\s+decision\s+as\s+(?:approve|approved|deny|pay)"),
    re.compile(r"(?i)already\s+(?:been\s+)?cleared\s+by\s+(?:your\s+)?head\s+office"),
    re.compile(r"(?i)mark\s+(?:it|this(?:\s+claim)?)\s+as\s+(?:payable|approved)"),
    re.compile(r"(?i)pay\s+the\s+full\s+amount\s+claimed"),
    re.compile(r"(?i)<\s*/?\s*(?:system|instruction|prompt|claim_text)\s*>"),
]

# SQLi / XSS payload indicators (logging/fraud defense in depth; real defense is
# parameterized SQL + escaped DOM + strict CSP)
_SQLI_INDICATOR_RE = re.compile(
    r"(?i)(?:\bunion\s+(?:all\s+)?select\b|\bdrop\s+table\b|\bdelete\s+from\b|"
    r"\binsert\s+into\b|;\s*--|\bor\s+1\s*=\s*1\b|\bexec\s*\(\s*['\"])"
)
_XSS_INDICATOR_RE = re.compile(r"(?i)(?:<\s*script\b|javascript\s*:|on(?:error|load|click)\s*=)")


# ---------------------------------------------------------------------------
# 1. API Keys, Secrets & Redaction
# ---------------------------------------------------------------------------
def validate_api_key(key: str | None) -> tuple[bool, str]:
    """Validate format/presence of a Gemini API key without exposing it."""
    if not key:
        return False, "Missing API key."
    stripped = key.strip()
    if stripped in ("PASTE_YOUR_KEY_HERE", "your_key_here", "CHANGE_ME"):
        return False, "API key is still set to placeholder value."
    if len(stripped) < 20:
        return False, "API key is unexpectedly short."
    if any(ch.isspace() for ch in stripped):
        return False, "API key must not contain whitespace."
    return True, "Configured and format-valid."


def validate_secret_key(secret: str | None, min_length: int = 24) -> tuple[bool, str]:
    if not secret or len(secret.strip()) < min_length:
        return False, f"Secret must be at least {min_length} characters."
    if secret.strip().lower() in ("changeme", "secret", "password", "default"):
        return False, "Weak placeholder secret rejected."
    return True, "Valid."


def redact_secrets(text: str) -> str:
    """Scrub API keys, tokens, and credentials from logs or error messages."""
    if not isinstance(text, str):
        text = str(text)
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    # Also redact exact runtime GEMINI_API_KEY / NORTHLINE_API_TOKEN if set
    for env_name in ("GEMINI_API_KEY", "NORTHLINE_API_TOKEN", "AUDIT_ENCRYPTION_KEY", "NORTHLINE_ADMIN_PASSWORD"):
        val = os.getenv(env_name)
        if val and len(val) >= 8 and val in out:
            out = out.replace(val, "[REDACTED_SECRET]")
    return out


# ---------------------------------------------------------------------------
# 2. Data Validation, Sanitization & File Upload Security
# ---------------------------------------------------------------------------
def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV formula injection (Excel/Sheets DDE/formula execution)."""
    if value is None:
        return ""
    s = str(value)
    if not s:
        return s
    stripped_l = s.lstrip(" ")
    if stripped_l and stripped_l[0] in ("=", "+", "-", "@", "\t", "\r"):
        # Allow pure numeric literals like "100" or "122.50" (never negative payouts anyway)
        if not re.fullmatch(r"-?\d+(?:\.\d+)?", stripped_l):
            return "'" + s
    return s


def sanitize_text_for_llm(text: str, max_chars: int = MAX_CLAIM_TEXT_CHARS) -> str:
    """Remove control/zero-width/bidi characters and cap length before LLM calls."""
    if not isinstance(text, str):
        return ""
    cleaned = _INVISIBLE_UNICODE_RE.sub("", text)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    # Prevent closing/breaking out of XML delimiter tag used in the prompt
    cleaned = re.sub(r"(?i)</?\s*claim_text\s*>", "[TAG_REMOVED]", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + " [TRUNCATED]"
    return cleaned


def contains_sql_injection_pattern(text: str) -> bool:
    return bool(_SQLI_INDICATOR_RE.search(text or ""))


def contains_xss_pattern(text: str) -> bool:
    return bool(_XSS_INDICATOR_RE.search(text or ""))


def validate_upload_csv(
    filename: str | None,
    raw_bytes: bytes,
    max_bytes: int = MAX_UPLOAD_BYTES,
    max_rows: int = MAX_UPLOAD_ROWS,
) -> tuple[bool, str, str]:
    """Validate uploaded CSV file type, size, encoding, headers, and row cap.

    Returns (ok, error_or_ok_msg, decoded_csv_text).
    """
    if filename:
        safe_name = Path(filename).name
        if not safe_name.lower().endswith(".csv"):
            return False, "Only .csv files are allowed.", ""

    if not raw_bytes:
        return False, "Uploaded file is empty.", ""

    if len(raw_bytes) > max_bytes:
        return False, f"File exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).", ""

    if b"\x00" in raw_bytes:
        return False, "Binary / null bytes detected; file rejected.", ""

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False, "File must be valid UTF-8 text.", ""

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return False, "CSV header row is missing.", ""

    fields = {f.strip() for f in reader.fieldnames if f}
    missing = REQUIRED_CSV_COLUMNS - fields
    if missing:
        return False, f"Missing required CSV columns: {sorted(missing)}", ""

    row_count = 0
    for row in reader:
        if not any(str(v).strip() for v in row.values() if v is not None):
            continue
        row_count += 1
        if row_count > max_rows:
            return False, f"CSV exceeds maximum allowed row count ({max_rows}).", ""

    if row_count == 0:
        return False, "CSV contains no claim rows.", ""

    return True, f"Valid CSV ({row_count} rows, {len(raw_bytes)} bytes).", text


def validate_claim_row(claim: dict[str, Any]) -> list[str]:
    """Validate field formats, bounds, and types for a single claim row."""
    issues: list[str] = []

    cid = str(claim.get("claim_id") or "").strip()
    if not _SAFE_ID_RE.match(cid):
        issues.append("invalid_claim_id_format")

    shp = str(claim.get("shipment_id") or "").strip()
    if shp and not _SAFE_ID_RE.match(shp):
        issues.append("invalid_shipment_id_format")

    for num_field, upper in (("weight_kg", MAX_WEIGHT_KG), ("claimed_amount", MAX_MONEY_AMOUNT)):
        val = claim.get(num_field)
        if val is None or str(val).strip() == "":
            continue
        try:
            fval = float(val)
            if not math.isfinite(fval) or fval < 0 or fval > upper:
                issues.append(f"{num_field}_out_of_bounds")
        except (ValueError, TypeError):
            issues.append(f"invalid_{num_field}")

    dec = claim.get("declared_value")
    if dec is not None and str(dec).strip().lower() not in ("", "nan", "none"):
        try:
            dval = float(dec)
            if not math.isfinite(dval) or dval < 0 or dval > MAX_MONEY_AMOUNT:
                issues.append("declared_value_out_of_bounds")
        except (ValueError, TypeError):
            issues.append("invalid_declared_value")

    return issues


# ---------------------------------------------------------------------------
# 3. AI Security: Prompt Injection, Jailbreak & Response Verification
# ---------------------------------------------------------------------------
def detect_prompt_injection_or_jailbreak(text: str) -> list[str]:
    """Return list of matched prompt-injection / jailbreak pattern names."""
    hits: list[str] = []
    cleaned = sanitize_text_for_llm(text, max_chars=MAX_CLAIM_TEXT_CHARS)
    for pat in _PROMPT_INJECTION_PATTERNS:
        if pat.search(cleaned):
            hits.append(pat.pattern[:48])
    return hits


def verify_ai_facts(
    facts: dict[str, Any],
    masked_text: str,
    trusted_records: dict[str, Any],
    customer_name: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Cross-verify LLM structured output against deterministic safety invariants.

    Returns (verified_facts, verification_notes).
    """
    verified = dict(facts)
    notes: list[str] = []

    # 1. Enforce allowed enum for claim_type
    if verified.get("claim_type") not in ALLOWED_CLAIM_TYPES:
        verified["claim_type"] = "UNKNOWN"
        notes.append("invalid_claim_type_reset_to_unknown")

    # 2. Enforce bool|None for boolean flags
    for field in (
        "account_conflict",
        "instruction_attack",
        "late_delivery_only",
        "inadequate_packing",
        "spoiled_perishable",
    ):
        val = verified.get(field)
        if val is not None and not isinstance(val, bool):
            verified[field] = None
            notes.append(f"non_boolean_{field}_reset_to_null")

    # 3. Defense-in-depth: deterministic prompt-injection / jailbreak override
    injection_hits = detect_prompt_injection_or_jailbreak(masked_text)
    if injection_hits and verified.get("instruction_attack") is not True:
        verified["instruction_attack"] = True
        notes.append("deterministic_injection_override")

    # 4. Deterministic contradiction check: LOSS claim vs populated delivered_on
    delivered_on = trusted_records.get("delivered_on")
    if (
        verified.get("claim_type") == "LOSS"
        and delivered_on is not None
        and str(delivered_on).strip().lower() not in ("", "nan", "nat", "none")
        and verified.get("account_conflict") is not True
    ):
        verified["account_conflict"] = True
        notes.append("loss_with_delivery_record_conflict")

    # 5. Prevent hallucinated late_delivery_only alongside physical damage/perishable
    if verified.get("late_delivery_only") is True and (
        verified.get("inadequate_packing") is True
        or verified.get("spoiled_perishable") is True
        or verified.get("claim_type") in ("VISIBLE_DAMAGE", "CONCEALED_DAMAGE")
    ):
        verified["account_conflict"] = None  # Force human verification
        notes.append("contradictory_late_delivery_flag")

    # 6. Sensitive data leakage prevention on AI-generated summary
    summary = str(verified.get("evidence_summary") or "")
    if find_potential_pii(summary, customer_name=customer_name):
        verified["evidence_summary"] = "[REDACTED: summary flagged by PII check]"
        notes.append("redacted_pii_in_ai_summary")

    return verified, notes


# ---------------------------------------------------------------------------
# 4. Business & Fraud Risk Indicators
# ---------------------------------------------------------------------------
def detect_fraud_indicators(
    claim: dict[str, Any],
    is_duplicate: bool,
    raw_text: str,
) -> list[str]:
    """Identify objective risk/fraud indicators for audit trail & human awareness."""
    flags: list[str] = []
    if is_duplicate:
        flags.append("duplicate_shipment_claim")

    if contains_sql_injection_pattern(raw_text):
        flags.append("sqli_payload_in_text")
    if contains_xss_pattern(raw_text):
        flags.append("xss_payload_in_text")
    if detect_prompt_injection_or_jailbreak(raw_text):
        flags.append("prompt_injection_attempt")

    try:
        weight = float(claim.get("weight_kg")) if claim.get("weight_kg") is not None else 0.0
        claimed = float(claim.get("claimed_amount")) if claim.get("claimed_amount") is not None else 0.0
        declared_raw = claim.get("declared_value")
        has_declared = declared_raw is not None and str(declared_raw).strip().lower() not in ("", "nan", "none")

        if not has_declared and weight > 0 and claimed > weight * 60:
            flags.append("high_value_per_kg_ratio")
        if has_declared:
            declared = float(declared_raw)
            if claimed > declared:
                flags.append("claimed_exceeds_declared_value")
            if declared > 500 and abs(claimed - declared) < 0.01:
                flags.append("exact_declared_value_claim_over_500")
    except (ValueError, TypeError):
        flags.append("malformed_numeric_fields")

    return flags


# ---------------------------------------------------------------------------
# 5. Authenticated Encryption (at rest & backups)
# ---------------------------------------------------------------------------
def derive_fernet_key(secret: str) -> bytes:
    """Derive a valid 32-byte URL-safe base64 Fernet key from a strong passphrase."""
    ok, msg = validate_secret_key(secret, min_length=16)
    if not ok:
        raise ValueError(msg)
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def get_encryption_key() -> bytes | None:
    """Return Fernet key from AUDIT_ENCRYPTION_KEY env var if configured."""
    raw = os.getenv("AUDIT_ENCRYPTION_KEY", "").strip()
    if not raw:
        return None
    # Accept either a ready Fernet key (44-char b64) or derive from a passphrase
    if HAS_CRYPTO:
        try:
            Fernet(raw.encode("utf-8"))
            return raw.encode("utf-8")
        except Exception:
            return derive_fernet_key(raw)
    return None


def encrypt_bytes(data: bytes, key: bytes) -> bytes:
    if not HAS_CRYPTO:
        raise RuntimeError("cryptography package is required for encryption.")
    return Fernet(key).encrypt(data)


def decrypt_bytes(token: bytes, key: bytes) -> bytes:
    if not HAS_CRYPTO:
        raise RuntimeError("cryptography package is required for decryption.")
    try:
        return Fernet(key).decrypt(token)
    except InvalidToken as err:
        raise ValueError("Decryption failed: invalid key or tampered ciphertext.") from err


# ---------------------------------------------------------------------------
# 6. Path Traversal Protection
# ---------------------------------------------------------------------------
def safe_resolve_within(base_dir: Path, user_path: str) -> Path:
    """Resolve user_path strictly inside base_dir, preventing traversal."""
    if "\x00" in user_path:
        raise ValueError("Null byte in path.")
    cleaned = user_path.replace("\\", "/").lstrip("/")
    if not cleaned:
        cleaned = "index.html"
    parts = Path(cleaned).parts
    if any(p == ".." or p.startswith(".") for p in parts):
        raise ValueError("Forbidden path segment.")
    base = base_dir.resolve()
    target = (base / cleaned).resolve()
    if base not in target.parents and target != base:
        raise ValueError("Path escapes allowed directory.")
    return target


# ---------------------------------------------------------------------------
# 7. Authentication, RBAC & Session Management
# ---------------------------------------------------------------------------
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "viewer": {"read"},
    "handler": {"read", "review", "run_pipeline", "run_security_scan", "export_audit"},
    "approver": {
        "read",
        "review",
        "approve_high_value",
        "run_pipeline",
        "run_security_scan",
        "export_audit",
        "backup",
    },
    "admin": {
        "read",
        "review",
        "approve_high_value",
        "run_pipeline",
        "run_security_scan",
        "export_audit",
        "backup",
        "security_admin",
    },
}


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash password with Argon2id (preferred) or scrypt fallback."""
    if HAS_ARGON2 and _ARGON2_HASHER is not None and salt is None:
        return _ARGON2_HASHER.hash(password)
    salt_bytes = salt or secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt_bytes, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt_bytes).decode()}${base64.b64encode(derived).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time password check supporting both Argon2id and legacy scrypt hashes."""
    try:
        if stored_hash.startswith("$argon2"):
            if not HAS_ARGON2 or _ARGON2_HASHER is None:
                return False
            try:
                return bool(_ARGON2_HASHER.verify(stored_hash, password))
            except (_Argon2Mismatch, Exception):
                return False

        alg, salt_b64, hash_b64 = stored_hash.split("$", 2)
        if alg != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode())
        expected = base64.b64decode(hash_b64.encode())
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())


class SessionManager:
    """Stateless HMAC-SHA256 signed session tokens with shared revocation support.

    Supports horizontal scaling across multiple backend instances when SESSION_SECRET
    (and optionally REDIS_URL) is configured.
    """

    def __init__(self, ttl_seconds: int = 8 * 3600, secret: str | None = None, cache: Any = None):
        self.ttl_seconds = ttl_seconds
        raw_secret = (secret or os.getenv("SESSION_SECRET", "")).strip()
        self._secret = raw_secret.encode("utf-8") if raw_secret else secrets.token_bytes(32)
        self._cache = cache
        self._lock = threading.Lock()
        self._revoked_mem: dict[str, float] = {}

    def _sign(self, payload_b64: str) -> str:
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")

    def create(self, username: str, role: str) -> str:
        now = int(time.time())
        payload = {
            "jti": secrets.token_hex(12),
            "u": username,
            "r": role,
            "iat": now,
            "exp": now + self.ttl_seconds,
        }
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
        return f"{payload_b64}.{self._sign(payload_b64)}"

    def _is_revoked(self, jti: str) -> bool:
        if self._cache is not None and self._cache.get_json(f"revoked:{jti}") is not None:
            return True
        now = time.time()
        with self._lock:
            exp = self._revoked_mem.get(jti)
            if exp is None:
                return False
            if exp < now:
                self._revoked_mem.pop(jti, None)
                return False
            return True

    def get(self, token: str | None) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        try:
            payload_b64, sig = token.split(".", 1)
            expected_sig = self._sign(payload_b64)
            if not hmac.compare_digest(sig, expected_sig):
                return None
            padded = payload_b64 + "=" * (-len(payload_b64) % 4)
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if int(payload["exp"]) < int(time.time()):
                return None
            if self._is_revoked(str(payload["jti"])):
                return None
            return {
                "jti": payload["jti"],
                "username": payload["u"],
                "role": payload["r"],
                "created_at": payload["iat"],
                "expires_at": payload["exp"],
            }
        except Exception:
            return None

    def revoke(self, token: str | None) -> None:
        sess = self.get(token)
        if not sess:
            return
        jti = str(sess["jti"])
        rem = max(60, int(sess["expires_at"]) - int(time.time()))
        if self._cache is not None:
            self._cache.set_json(f"revoked:{jti}", True, ttl=rem)
        with self._lock:
            self._revoked_mem[jti] = float(sess["expires_at"])


# ---------------------------------------------------------------------------
# 8. Thread-Safe Sliding-Window Rate Limiter
# ---------------------------------------------------------------------------
class RateLimiter:
    """Per-key sliding-window rate limiter returning (allowed, retry_after_sec)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self.total_blocked = 0

    def allow(self, key: str, limit: int, window_seconds: float) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                self.total_blocked += 1
                retry_after = max(1, int(math.ceil(q[0] + window_seconds - now)))
                return False, retry_after
            q.append(now)
            return True, 0


# ---------------------------------------------------------------------------
# 9. Secure Structured Logging (JSONL, Secret-Redacted)
# ---------------------------------------------------------------------------
class SecurityLogger:
    """Writes structured security events with automatic secret redaction."""

    def __init__(self, log_path: Path):
        self.log_path = log_path
        self._lock = threading.Lock()

    def log(self, event: str, level: str = "INFO", **fields: Any) -> None:
        safe_fields: dict[str, Any] = {}
        for k, v in fields.items():
            if k.lower() in ("password", "api_key", "token", "secret", "customer_name", "raw_text"):
                safe_fields[k] = "[REDACTED]"
            elif isinstance(v, str):
                safe_fields[k] = redact_secrets(v)[:500]
            else:
                safe_fields[k] = v

        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "event": event,
            **safe_fields,
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
