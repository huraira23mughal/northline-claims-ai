"""Hardened, horizontally scalable HTTP server for Northline Claims AI.

Production & Security controls enforced:
- Stateless HMAC-SHA256 session tokens + Redis/memory revocation (scales horizontally)
- Argon2id password hashing (with legacy scrypt verification)
- Redis caching (via REDIS_URL) with automatic in-memory TTL fallback
- Brotli (br) and gzip response compression
- Request tracing (X-Request-ID, X-Response-Time-Ms) & P50/P95/P99 latency metrics
- Idempotency-Key deduplication on POST /api/reviews, /api/run, /api/jobs/run
- Background job queue (POST /api/jobs/run -> 202 + GET /api/jobs/<id>)
- Server-side pagination on GET /api/claims (zero N+1 queries)
- Automatic periodic SQLite backups + retention pruning
- Strict CSP, CORS allowlist, per-IP rate limiting, RBAC, and path traversal guard

Usage:
    python backend/serve_dashboard.py --open
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import sys
import tempfile
import time
import uuid
import webbrowser
from datetime import date
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from dotenv import load_dotenv

try:
    import brotli as _brotli_pkg

    HAS_BROTLI = True
except ImportError:  # pragma: no cover
    _brotli_pkg = None
    HAS_BROTLI = False

BACKEND_DIR = Path(__file__).resolve().parent
ROOT = BACKEND_DIR.parent
FRONTEND_DIR = ROOT / "frontend"
OUTPUT_DIR = ROOT / "output"
DOCS_DIR = ROOT / "docs"
DATA_DIR = ROOT / "data"

load_dotenv(ROOT / ".env", override=False)

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from audit_db import AuditDB, DEFAULT_DB_PATH
from infra import (
    AutoBackupScheduler,
    BackgroundJobQueue,
    CacheBackend,
    IdempotencyStore,
    LatencyTracker,
)
from run_pipeline import run_claims
from security import (
    MAX_UPLOAD_BYTES,
    RateLimiter,
    SecurityLogger,
    SessionManager,
    has_permission,
    hash_password,
    redact_secrets,
    safe_resolve_within,
    validate_upload_csv,
    verify_password,
)

SESSION_COOKIE = "northline_session"
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_WEAK_PASSWORDS = {"password", "password123", "1234567890", "admin12345", "qwerty1234"}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


class AppState:
    """Shared stateless-friendly server state initialized safely at startup."""

    def __init__(self, auth_required: bool | None = None):
        env_auth = os.getenv("DASHBOARD_AUTH_REQUIRED", "true").strip().lower()
        self.auth_required = (env_auth not in ("0", "false", "no")) if auth_required is None else auth_required
        self.force_https = os.getenv("FORCE_HTTPS", "false").strip().lower() in ("1", "true", "yes")
        self.instance_id = os.getenv("INSTANCE_ID", f"node-{uuid.uuid4().hex[:6]}")
        self.allowed_origins = {
            o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()
        }
        self.api_token = os.getenv("NORTHLINE_API_TOKEN", "").strip() or None
        self.cache = CacheBackend(default_ttl=120)
        self.sessions = SessionManager(ttl_seconds=8 * 3600, cache=self.cache)
        self.idempotency = IdempotencyStore(self.cache, ttl_seconds=600)
        self.jobs = BackgroundJobQueue(max_workers=2)
        self.latency = LatencyTracker(max_samples=1000)
        self.limiter = RateLimiter()
        self.logger = SecurityLogger(OUTPUT_DIR / "security.log")
        self.db = AuditDB(DEFAULT_DB_PATH)
        self.users: dict[str, dict[str, str]] = {}
        self.generated_passwords: dict[str, str] = {}
        self._init_users()

    def _init_users(self) -> None:
        admin_user = os.getenv("NORTHLINE_ADMIN_USER", "admin").strip() or "admin"
        admin_pw = os.getenv("NORTHLINE_ADMIN_PASSWORD", "").strip()
        if not admin_pw:
            admin_pw = secrets.token_urlsafe(12)
            self.generated_passwords[admin_user] = admin_pw
        self.users[admin_user] = {"hash": hash_password(admin_pw), "role": "admin"}

        hnd_user = os.getenv("NORTHLINE_HANDLER_USER", "handler").strip() or "handler"
        hnd_pw = os.getenv("NORTHLINE_HANDLER_PASSWORD", "").strip()
        if not hnd_pw:
            hnd_pw = secrets.token_urlsafe(12)
            self.generated_passwords[hnd_user] = hnd_pw
        self.users[hnd_user] = {"hash": hash_password(hnd_pw), "role": "handler"}


APP_STATE: AppState | None = None


def _read_json(path: Path) -> Any:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _load_claims_base() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    audit = _read_json(OUTPUT_DIR / "audit_log.json") or {}
    decisions_rows = _read_csv_rows(OUTPUT_DIR / "decisions.csv")
    audit_by_id = {c["claim_id"]: c for c in audit.get("claims", [])}
    claims: list[dict[str, Any]] = []
    for row in decisions_rows:
        cid = row.get("claim_id", "")
        entry = audit_by_id.get(cid, {})
        claims.append(
            {
                "claim_id": cid,
                "shipment_id": entry.get("shipment_id", ""),
                "decision": row.get("decision", ""),
                "payout_amount": row.get("payout_amount", "0"),
                "policy_basis": row.get("policy_basis", ""),
                "reason": row.get("reason", ""),
                "is_duplicate": bool(entry.get("is_duplicate", False)),
                "duplicate_of": entry.get("duplicate_of"),
                "masked_claim_text": entry.get("masked_claim_text", ""),
                "extracted_facts": entry.get("extracted_facts"),
                "fraud_flags": entry.get("fraud_flags") or [],
                "verification_notes": entry.get("verification_notes") or [],
            }
        )
    return audit.get("summary") or {}, claims


def build_dashboard_payload(state: AppState) -> dict[str, Any]:
    """Assemble PII-free dashboard payload (cached in Redis/memory)."""
    cached = state.cache.get_json("dash:payload")
    if cached is not None:
        return cached

    summary, claims = _load_claims_base()
    eval_report = _read_json(OUTPUT_DIR / "evaluation_report.json") or {}
    history_discrepancies = _read_csv_rows(OUTPUT_DIR / "history_policy_audit.csv")
    reviews = state.db.get_reviews_for_claims([c["claim_id"] for c in claims])

    payload = {
        "summary": summary,
        "claims": claims,
        "reviews": reviews,
        "evaluation": eval_report,
        "history_discrepancies": history_discrepancies,
        "cache_backend": state.cache.backend_name,
        "pii_safe": True,
    }
    state.cache.set_json("dash:payload", payload, ttl=90)
    return payload


def build_paginated_claims(
    state: AppState,
    page: int = 1,
    page_size: int = 20,
    decision: str = "ALL",
    basis: str = "ALL",
    search: str = "",
    sort: str = "needs_first",
) -> dict[str, Any]:
    """Server-side filtered & paginated claims using batched SQL review lookup (no N+1)."""
    page = max(1, page)
    page_size = max(1, min(100, page_size))
    cache_key = f"claims:{page}:{page_size}:{decision}:{basis}:{sort}:{search.lower()}"
    cached = state.cache.get_json(cache_key)
    if cached is not None:
        return cached

    _, all_claims = _load_claims_base()
    q = search.strip().lower()
    filtered = [
        c
        for c in all_claims
        if (decision == "ALL" or c["decision"] == decision)
        and (basis == "ALL" or c["policy_basis"] == basis)
        and (
            not q
            or q in f"{c['claim_id']} {c['policy_basis']} {c['reason']} {c['masked_claim_text']}".lower()
        )
    ]

    priority = {"ESCALATE": 0, "DENY": 1, "APPROVE": 2}
    if sort == "payout_desc":
        filtered.sort(key=lambda c: (-float(c["payout_amount"] or 0), c["claim_id"]))
    elif sort == "claim_id_asc":
        filtered.sort(key=lambda c: c["claim_id"])
    else:
        filtered.sort(key=lambda c: (priority.get(c["decision"], 3), c["claim_id"]))

    total = len(filtered)
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, total_pages)
    start = (page - 1) * page_size
    page_items = filtered[start : start + page_size]

    # Single batched SQL query for this page's reviews (zero N+1)
    reviews = state.db.get_reviews_for_claims([c["claim_id"] for c in page_items])

    result = {
        "items": page_items,
        "reviews": reviews,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages,
    }
    state.cache.set_json(cache_key, result, ttl=60)
    return result


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        if args and str(args[1]).startswith(("4", "5")):
            super().log_message(format, *args)

    @property
    def state(self) -> AppState:
        assert APP_STATE is not None
        return APP_STATE

    def _client_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return fwd or (self.client_address[0] if self.client_address else "unknown")

    def _begin_trace(self) -> tuple[str, float]:
        incoming = (self.headers.get("X-Request-ID") or "").strip()
        trace_id = incoming[:64] if re.match(r"^[A-Za-z0-9._-]{4,64}$", incoming) else f"req-{uuid.uuid4().hex[:12]}"
        return trace_id, time.perf_counter()

    def _finish_trace(self, trace_id: str, start_ts: float, path: str, status: int, actor: str = "anon") -> None:
        dur_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
        self.state.latency.record(dur_ms)
        if path.startswith("/api/"):
            self.state.logger.log(
                "http_request",
                trace_id=trace_id,
                method=self.command,
                path=path,
                status=status,
                duration_ms=dur_ms,
                actor=actor,
                instance=self.state.instance_id,
            )

    def _apply_common_headers(self, trace_id: str = "", dur_ms: float | None = None) -> None:
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if trace_id:
            self.send_header("X-Request-ID", trace_id)
        if dur_ms is not None:
            self.send_header("X-Response-Time-Ms", f"{dur_ms:.2f}")
        self.send_header("X-Instance-ID", self.state.instance_id)
        origin = self.headers.get("Origin")
        if origin and origin in self.state.allowed_origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")

    def _compress_payload(self, raw: bytes, content_type: str) -> tuple[bytes, str | None]:
        if len(raw) < 512:
            return raw, None
        compressible = content_type.startswith(("application/json", "text/", "application/javascript", "image/svg+xml"))
        if not compressible:
            return raw, None
        ae = self.headers.get("Accept-Encoding", "").lower()
        if "br" in ae and HAS_BROTLI and _brotli_pkg is not None:
            return _brotli_pkg.compress(raw, quality=4), "br"
        if "gzip" in ae:
            return gzip.compress(raw, compresslevel=5), "gzip"
        return raw, None

    def _send_json(
        self,
        payload: Any,
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
        trace_id: str = "",
        start_ts: float | None = None,
    ) -> None:
        raw = json.dumps(payload).encode("utf-8")
        body, encoding = self._compress_payload(raw, "application/json")
        dur_ms = round((time.perf_counter() - start_ts) * 1000.0, 2) if start_ts else None
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if encoding:
            self.send_header("Content-Encoding", encoding)
            self.send_header("Vary", "Accept-Encoding")
        self._apply_common_headers(trace_id=trace_id, dur_ms=dur_ms)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        data: bytes,
        content_type: str,
        download_name: str | None = None,
        status: int = 200,
        trace_id: str = "",
        start_ts: float | None = None,
    ) -> None:
        body, encoding = self._compress_payload(data, content_type)
        dur_ms = round((time.perf_counter() - start_ts) * 1000.0, 2) if start_ts else None
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if encoding:
            self.send_header("Content-Encoding", encoding)
            self.send_header("Vary", "Accept-Encoding")
        self._apply_common_headers(trace_id=trace_id, dur_ms=dur_ms)
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(body)

    def _read_session_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _current_user(self) -> dict[str, Any] | None:
        auth_hdr = self.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer ") and self.state.api_token:
            supplied = auth_hdr[7:].strip()
            if hmac.compare_digest(supplied, self.state.api_token):
                return {"username": "api-token", "role": "admin"}

        sess = self.state.sessions.get(self._read_session_token())
        if sess:
            return {"username": sess["username"], "role": sess["role"]}

        if not self.state.auth_required:
            return {"username": "local-dev", "role": "admin"}

        return None

    def _require(self, permission: str, trace_id: str = "", start_ts: float | None = None) -> dict[str, Any] | None:
        user = self._current_user()
        if not user:
            self._send_json({"error": "Authentication required."}, status=401, trace_id=trace_id, start_ts=start_ts)
            return None
        if not has_permission(user["role"], permission):
            self.state.logger.log(
                "authorization_denied",
                level="WARNING",
                trace_id=trace_id,
                actor=user["username"],
                role=user["role"],
                permission=permission,
                path=urlparse(self.path).path,
            )
            self._send_json(
                {"error": f"Forbidden: role '{user['role']}' lacks '{permission}'."},
                status=403,
                trace_id=trace_id,
                start_ts=start_ts,
            )
            return None
        return user

    def _check_rate_limit(self, bucket: str, limit: int, window_sec: float, trace_id: str = "", start_ts: float | None = None) -> bool:
        key = f"{self._client_ip()}:{bucket}"
        allowed, retry_after = self.state.limiter.allow(key, limit, window_sec)
        if not allowed:
            self.state.logger.log("rate_limit_exceeded", level="WARNING", trace_id=trace_id, bucket=bucket, ip=self._client_ip())
            self._send_json(
                {"error": "Too many requests. Please slow down."},
                status=429,
                extra_headers={"Retry-After": str(retry_after)},
                trace_id=trace_id,
                start_ts=start_ts,
            )
            return False
        return True

    def _read_json_body(self, max_bytes: int = MAX_UPLOAD_BYTES + 262_144, trace_id: str = "", start_ts: float | None = None) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json({"error": "Invalid Content-Length header."}, status=400, trace_id=trace_id, start_ts=start_ts)
            return None
        if length <= 0 or length > max_bytes:
            self._send_json({"error": f"Payload size must be 1..{max_bytes} bytes."}, status=400, trace_id=trace_id, start_ts=start_ts)
            return None
        try:
            parsed = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json({"error": "Malformed JSON payload."}, status=400, trace_id=trace_id, start_ts=start_ts)
            return None
        if not isinstance(parsed, dict):
            self._send_json({"error": "JSON body must be an object."}, status=400, trace_id=trace_id, start_ts=start_ts)
            return None
        return parsed

    def _execute_csv_run(
        self,
        validated_text: str,
        mode: str,
        dec_date: date,
        actor: str,
        progress_cb: Any = None,
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            in_path = tmp_dir / "input.csv"
            out_path = tmp_dir / "decisions.csv"
            audit_path = tmp_dir / "audit.json"
            in_path.write_text(validated_text, encoding="utf-8")

            hist_path = DATA_DIR / "claims_history.csv"
            summary = run_claims(
                input_path=in_path,
                output_path=out_path,
                history_path=hist_path if hist_path.exists() else None,
                audit_log_path=audit_path,
                mode=mode,
                min_interval_sec=0.5 if mode == "gemini" else 0.0,
                decision_date=dec_date,
                actor=actor,
                max_retries=2,
                progress_cb=progress_cb,
            )
            audit_data = _read_json(audit_path) or {}
            out_csv = out_path.read_text(encoding="utf-8")
            rows = list(csv.DictReader(io.StringIO(out_csv)))
            audit_by_id = {c["claim_id"]: c for c in audit_data.get("claims", [])}
            results = [
                {
                    "claim_id": r["claim_id"],
                    "shipment_id": audit_by_id.get(r["claim_id"], {}).get("shipment_id", ""),
                    "decision": r["decision"],
                    "payout_amount": r["payout_amount"],
                    "policy_basis": r["policy_basis"],
                    "reason": r["reason"],
                    "masked_claim_text": audit_by_id.get(r["claim_id"], {}).get("masked_claim_text", ""),
                    "extracted_facts": audit_by_id.get(r["claim_id"], {}).get("extracted_facts"),
                    "fraud_flags": audit_by_id.get(r["claim_id"], {}).get("fraud_flags") or [],
                    "is_duplicate": bool(audit_by_id.get(r["claim_id"], {}).get("is_duplicate", False)),
                }
                for r in rows
            ]
            return {"summary": summary, "results": results, "decisions_csv": out_csv}

    def do_OPTIONS(self) -> None:
        trace_id, start_ts = self._begin_trace()
        origin = self.headers.get("Origin")
        if origin and origin in self.state.allowed_origins:
            self.send_response(204)
            self._apply_common_headers(trace_id=trace_id)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, Idempotency-Key, X-Request-ID")
            self.end_headers()
        else:
            self._send_json({"error": "Cross-origin request blocked by CORS policy."}, status=403, trace_id=trace_id, start_ts=start_ts)

    def do_GET(self) -> None:
        trace_id, start_ts = self._begin_trace()
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(
                {
                    "ok": True,
                    "pii_safe": True,
                    "auth_required": self.state.auth_required,
                    "instance_id": self.state.instance_id,
                    "cache_backend": self.state.cache.backend_name,
                    "brotli_enabled": HAS_BROTLI,
                    "latency": self.state.latency.summary(),
                },
                trace_id=trace_id,
                start_ts=start_ts,
            )
            self._finish_trace(trace_id, start_ts, path, 200)
            return

        if path.startswith("/api/"):
            if not self._check_rate_limit("api_read", limit=120, window_sec=60, trace_id=trace_id, start_ts=start_ts):
                self._finish_trace(trace_id, start_ts, path, 429)
                return

        if path == "/api/metrics":
            user = self._require("read", trace_id=trace_id, start_ts=start_ts)
            if not user:
                self._finish_trace(trace_id, start_ts, path, 401)
                return
            self._send_json(
                {
                    "instance_id": self.state.instance_id,
                    "cache_backend": self.state.cache.backend_name,
                    "latency": self.state.latency.summary(),
                    "rate_limit_blocked_total": self.state.limiter.total_blocked,
                },
                trace_id=trace_id,
                start_ts=start_ts,
            )
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        if path == "/api/auth/me":
            user = self._current_user()
            if not user:
                self._send_json({"authenticated": False, "auth_required": self.state.auth_required}, status=200, trace_id=trace_id, start_ts=start_ts)
                self._finish_trace(trace_id, start_ts, path, 200)
                return
            self._send_json({"authenticated": True, "auth_required": self.state.auth_required, "user": user}, trace_id=trace_id, start_ts=start_ts)
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        if path == "/api/dashboard":
            user = self._require("read", trace_id=trace_id, start_ts=start_ts)
            if not user:
                self._finish_trace(trace_id, start_ts, path, 401)
                return
            self._send_json(build_dashboard_payload(self.state), trace_id=trace_id, start_ts=start_ts)
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        if path == "/api/claims":
            user = self._require("read", trace_id=trace_id, start_ts=start_ts)
            if not user:
                self._finish_trace(trace_id, start_ts, path, 401)
                return
            qs = parse_qs(parsed.query)
            try:
                page = int(qs.get("page", ["1"])[0])
                page_size = int(qs.get("page_size", ["20"])[0])
            except ValueError:
                self._send_json({"error": "Invalid page or page_size"}, status=400, trace_id=trace_id, start_ts=start_ts)
                self._finish_trace(trace_id, start_ts, path, 400, user["username"])
                return
            payload = build_paginated_claims(
                self.state,
                page=page,
                page_size=page_size,
                decision=qs.get("decision", ["ALL"])[0],
                basis=qs.get("basis", ["ALL"])[0],
                search=qs.get("search", [""])[0],
                sort=qs.get("sort", ["needs_first"])[0],
            )
            self._send_json(payload, trace_id=trace_id, start_ts=start_ts)
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        if path.startswith("/api/jobs/"):
            user = self._require("run_pipeline", trace_id=trace_id, start_ts=start_ts)
            if not user:
                self._finish_trace(trace_id, start_ts, path, 401)
                return
            job_id = path.split("/api/jobs/", 1)[1].strip()
            job = self.state.jobs.get(job_id)
            if not job:
                self._send_json({"error": "Job not found"}, status=404, trace_id=trace_id, start_ts=start_ts)
                self._finish_trace(trace_id, start_ts, path, 404, user["username"])
                return
            self._send_json(job, trace_id=trace_id, start_ts=start_ts)
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        if path == "/api/download/decisions.csv":
            user = self._require("read", trace_id=trace_id, start_ts=start_ts)
            if not user:
                self._finish_trace(trace_id, start_ts, path, 401)
                return
            csv_path = OUTPUT_DIR / "decisions.csv"
            if not csv_path.exists():
                self._send_json({"error": "decisions.csv not found"}, status=404, trace_id=trace_id, start_ts=start_ts)
                return
            self._send_bytes(csv_path.read_bytes(), "text/csv; charset=utf-8", download_name="decisions.csv", trace_id=trace_id, start_ts=start_ts)
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        if path == "/api/download/history_policy_audit.csv":
            user = self._require("export_audit", trace_id=trace_id, start_ts=start_ts)
            if not user:
                self._finish_trace(trace_id, start_ts, path, 401)
                return
            csv_path = OUTPUT_DIR / "history_policy_audit.csv"
            if not csv_path.exists():
                self._send_json({"error": "history_policy_audit.csv not found"}, status=404, trace_id=trace_id, start_ts=start_ts)
                return
            self._send_bytes(
                csv_path.read_bytes(),
                "text/csv; charset=utf-8",
                download_name="history_policy_audit.csv",
                trace_id=trace_id,
                start_ts=start_ts,
            )
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        static_root = (FRONTEND_DIR / "dist") if (FRONTEND_DIR / "dist" / "index.html").is_file() else FRONTEND_DIR
        try:
            target = safe_resolve_within(static_root, "index.html" if path == "/" else path)
        except ValueError:
            self.state.logger.log("path_traversal_blocked", level="WARNING", trace_id=trace_id, path=path, ip=self._client_ip())
            self._send_json({"error": "Forbidden"}, status=403, trace_id=trace_id, start_ts=start_ts)
            return

        if not target.is_file():
            self._send_json({"error": "Not found"}, status=404, trace_id=trace_id, start_ts=start_ts)
            return

        ctype, _ = mimetypes.guess_type(str(target))
        if ctype is None:
            ctype = "application/octet-stream"
        if ctype.startswith(("text/", "application/javascript")):
            ctype += "; charset=utf-8"
        self._send_bytes(target.read_bytes(), ctype, trace_id=trace_id, start_ts=start_ts)

    def do_POST(self) -> None:
        trace_id, start_ts = self._begin_trace()
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/signup":
            if not self._check_rate_limit("signup", limit=10, window_sec=300, trace_id=trace_id, start_ts=start_ts):
                return
            body = self._read_json_body(max_bytes=4096, trace_id=trace_id, start_ts=start_ts)
            if body is None:
                return
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            if not _USERNAME_RE.match(username):
                self._send_json({"error": "Username must be 3–32 characters (letters, numbers, _, ., -)."}, status=400, trace_id=trace_id, start_ts=start_ts)
                return
            if len(password) < 10 or password.lower() in _WEAK_PASSWORDS or password.lower() == username.lower():
                self._send_json({"error": "Password must be at least 10 characters and not easy to guess."}, status=400, trace_id=trace_id, start_ts=start_ts)
                return
            if username in self.state.users:
                self._send_json({"error": "Username is already taken."}, status=409, trace_id=trace_id, start_ts=start_ts)
                return
            pw_hash = hash_password(password)
            created = self.state.db.create_user(username=username, password_hash=pw_hash, role="handler")
            if not created:
                self._send_json({"error": "Username is already taken."}, status=409, trace_id=trace_id, start_ts=start_ts)
                return
            self.state.logger.log("signup_success", trace_id=trace_id, actor=username, role="handler", ip=self._client_ip())
            self._send_json(
                {"ok": True, "message": "Account created with 'handler' role. You can now sign in.", "user": {"username": username, "role": "handler"}},
                status=201,
                trace_id=trace_id,
                start_ts=start_ts,
            )
            self._finish_trace(trace_id, start_ts, path, 201, username)
            return

        if path == "/api/auth/login":
            if not self._check_rate_limit("login", limit=12, window_sec=300, trace_id=trace_id, start_ts=start_ts):
                return
            body = self._read_json_body(max_bytes=4096, trace_id=trace_id, start_ts=start_ts)
            if body is None:
                return
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            rec = self.state.users.get(username) or self.state.db.get_user(username)
            if not rec or not verify_password(password, rec["hash"]):
                self.state.logger.log("login_failed", level="WARNING", trace_id=trace_id, username=username, ip=self._client_ip())
                self._send_json({"error": "Invalid username or password."}, status=401, trace_id=trace_id, start_ts=start_ts)
                self._finish_trace(trace_id, start_ts, path, 401)
                return
            token = self.state.sessions.create(username, rec["role"])
            self.state.logger.log("login_success", trace_id=trace_id, actor=username, role=rec["role"], ip=self._client_ip())
            self.state.db.append_event(actor=username, action="LOGIN", details={"role": rec["role"]})
            sec_flag = "; Secure" if self.state.force_https else ""
            cookie_val = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800{sec_flag}"
            self._send_json(
                {"ok": True, "user": {"username": username, "role": rec["role"]}},
                extra_headers={"Set-Cookie": cookie_val},
                trace_id=trace_id,
                start_ts=start_ts,
            )
            self._finish_trace(trace_id, start_ts, path, 200, username)
            return

        if path == "/api/auth/logout":
            self.state.sessions.revoke(self._read_session_token())
            sec_flag = "; Secure" if self.state.force_https else ""
            cookie_val = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{sec_flag}"
            self._send_json({"ok": True}, extra_headers={"Set-Cookie": cookie_val}, trace_id=trace_id, start_ts=start_ts)
            self._finish_trace(trace_id, start_ts, path, 200)
            return

        if path == "/api/reviews":
            if not self._check_rate_limit("api_write", limit=40, window_sec=60, trace_id=trace_id, start_ts=start_ts):
                return
            user = self._require("review", trace_id=trace_id, start_ts=start_ts)
            if not user:
                return
            idem_key = (self.headers.get("Idempotency-Key") or "").strip() or None
            cached_resp = self.state.idempotency.get(user["username"], path, idem_key)
            if cached_resp is not None:
                st, b = cached_resp
                self._send_json(b, status=st, extra_headers={"X-Idempotent-Replay": "true"}, trace_id=trace_id, start_ts=start_ts)
                return

            body = self._read_json_body(max_bytes=16_384, trace_id=trace_id, start_ts=start_ts)
            if body is None:
                return
            claim_id = str(body.get("claim_id") or "").strip()
            override = str(body.get("override_decision") or "").strip().upper() or None
            note = str(body.get("note") or "")
            if not claim_id:
                self._send_json({"error": "claim_id is required."}, status=400, trace_id=trace_id, start_ts=start_ts)
                return
            if override and override not in ("APPROVE", "DENY", "ESCALATE"):
                self._send_json({"error": "override_decision must be APPROVE, DENY, or ESCALATE."}, status=400, trace_id=trace_id, start_ts=start_ts)
                return

            if override == "APPROVE":
                for row in _read_csv_rows(OUTPUT_DIR / "decisions.csv"):
                    if row.get("claim_id") == claim_id and "Finance Memo" in row.get("policy_basis", ""):
                        if not has_permission(user["role"], "approve_high_value"):
                            self._send_json(
                                {"error": "Approving a payout above $500 requires approver/admin role (Finance Memo)."},
                                status=403,
                                trace_id=trace_id,
                                start_ts=start_ts,
                            )
                            return

            self.state.db.save_review(claim_id, user["username"], user["role"], override, note)
            self.state.cache.delete_prefix("dash:")
            self.state.cache.delete_prefix("claims:")
            resp_body = {"ok": True, "reviews": self.state.db.get_latest_reviews()}
            self.state.idempotency.set(user["username"], path, idem_key, 200, resp_body)
            self._send_json(resp_body, trace_id=trace_id, start_ts=start_ts)
            self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            return

        if path in ("/api/run", "/api/jobs/run"):
            if not self._check_rate_limit("pipeline_run", limit=8, window_sec=60, trace_id=trace_id, start_ts=start_ts):
                return
            user = self._require("run_pipeline", trace_id=trace_id, start_ts=start_ts)
            if not user:
                return
            idem_key = (self.headers.get("Idempotency-Key") or "").strip() or None
            cached_resp = self.state.idempotency.get(user["username"], path, idem_key)
            if cached_resp is not None:
                st, b = cached_resp
                self._send_json(b, status=st, extra_headers={"X-Idempotent-Replay": "true"}, trace_id=trace_id, start_ts=start_ts)
                return

            body = self._read_json_body(trace_id=trace_id, start_ts=start_ts)
            if body is None:
                return

            csv_text = body.get("csv_text", "")
            filename = body.get("filename", "upload.csv")
            mode = body.get("mode", "keyword")
            decision_date_str = body.get("decision_date", "2026-11-16")

            if mode not in ("keyword", "gemini"):
                self._send_json({"error": "mode must be 'keyword' or 'gemini'"}, status=400, trace_id=trace_id, start_ts=start_ts)
                return
            if not isinstance(csv_text, str):
                self._send_json({"error": "csv_text must be a string"}, status=400, trace_id=trace_id, start_ts=start_ts)
                return

            ok, msg, validated_text = validate_upload_csv(filename, csv_text.encode("utf-8"))
            if not ok:
                self.state.logger.log("upload_rejected", level="WARNING", trace_id=trace_id, actor=user["username"], reason=msg)
                self._send_json({"error": msg}, status=400, trace_id=trace_id, start_ts=start_ts)
                return

            try:
                dec_date = date.fromisoformat(decision_date_str)
            except ValueError:
                self._send_json({"error": "decision_date must be YYYY-MM-DD"}, status=400, trace_id=trace_id, start_ts=start_ts)
                return

            if path == "/api/jobs/run":
                job_id = self.state.jobs.submit(
                    lambda jid: self._execute_csv_run(
                        validated_text,
                        mode,
                        dec_date,
                        user["username"],
                        progress_cb=lambda done, total: self.state.jobs.update_progress(jid, done, total),
                    ),
                    pass_job_id=True,
                )
                resp_body = {"job_id": job_id, "status": "QUEUED"}
                self.state.idempotency.set(user["username"], path, idem_key, 202, resp_body)
                self._send_json(resp_body, status=202, trace_id=trace_id, start_ts=start_ts)
                self._finish_trace(trace_id, start_ts, path, 202, user["username"])
                return

            try:
                resp_body = self._execute_csv_run(validated_text, mode, dec_date, user["username"])
                self.state.idempotency.set(user["username"], path, idem_key, 200, resp_body)
                self._send_json(resp_body, trace_id=trace_id, start_ts=start_ts)
                self._finish_trace(trace_id, start_ts, path, 200, user["username"])
            except Exception as err:
                safe_err = redact_secrets(f"{type(err).__name__}: {err}")[:300]
                self.state.logger.log("pipeline_run_error", level="ERROR", trace_id=trace_id, actor=user["username"], error=safe_err)
                self._send_json({"error": safe_err}, status=400, trace_id=trace_id, start_ts=start_ts)
                self._finish_trace(trace_id, start_ts, path, 400, user["username"])
            return

        self._send_json({"error": "Not found"}, status=404, trace_id=trace_id, start_ts=start_ts)


def main() -> None:
    global APP_STATE
    parser = argparse.ArgumentParser(description="Serve the hardened Northline Claims AI Dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--open", action="store_true", help="Open browser automatically.")
    parser.add_argument("--no-auth", action="store_true", help="Disable login for local demo only.")
    args = parser.parse_args()

    APP_STATE = AppState(auth_required=False if args.no_auth else None)
    backup_scheduler = AutoBackupScheduler(lambda: AuditDB(DEFAULT_DB_PATH), interval_seconds=3600, keep_last=10)
    backup_scheduler.start()

    url = f"http://{args.host}:{args.port}"
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    print(f"Northline Claims AI Dashboard running at {url} ({APP_STATE.instance_id})")
    print(
        f"Infra: Cache={APP_STATE.cache.backend_name} | Brotli={'on' if HAS_BROTLI else 'off'} | "
        "Stateless Sessions | CircuitBreaker | AutoBackup (hourly)"
    )
    if APP_STATE.auth_required and APP_STATE.generated_passwords:
        print("Ephemeral credentials generated for this run (set in .env to persist):")
        for u, pw in APP_STATE.generated_passwords.items():
            role = APP_STATE.users[u]["role"]
            print(f"  {u} ({role}) -> password: {pw}")
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        backup_scheduler.stop()
        APP_STATE.jobs.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
