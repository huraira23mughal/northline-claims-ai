"""Hardened SQLite audit trail database with tamper-evident hash chaining.

Security guarantees:
- 100% parameterized SQL queries (`?` placeholders) — immune to SQL injection.
- Never stores customer_name, phone numbers, emails, or unmasked claim text.
- SHA-256 hash chain across `audit_events` detects post-hoc row tampering.
- Supports online SQLite backups, encrypted via Fernet when AUDIT_ENCRYPTION_KEY is set.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from security import encrypt_bytes, get_encryption_key, redact_secrets

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "output" / "claims_audit.db"


class AuditDB:
    def __init__(self, db_path: Path = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _raw_connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = self._raw_connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS claims_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    claim_id TEXT NOT NULL,
                    shipment_id TEXT,
                    decision TEXT NOT NULL CHECK (decision IN ('APPROVE', 'DENY', 'ESCALATE')),
                    payout_amount REAL NOT NULL CHECK (payout_amount >= 0),
                    policy_basis TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    is_duplicate INTEGER NOT NULL DEFAULT 0,
                    masked_claim_text TEXT,
                    fraud_flags_json TEXT,
                    decided_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS review_overrides (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    claim_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    override_decision TEXT,
                    note TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('viewer', 'handler', 'approver', 'admin')),
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    entity_id TEXT,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    row_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_claims_dec_claim_id ON claims_decisions(claim_id);
                CREATE INDEX IF NOT EXISTS idx_reviews_claim_id ON review_overrides(claim_id);
                CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
                """
            )

    @staticmethod
    def _compute_hash(ts: str, actor: str, action: str, entity_id: str, details_json: str, prev_hash: str) -> str:
        payload = f"{ts}|{actor}|{action}|{entity_id}|{details_json}|{prev_hash}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append_event(
        self,
        actor: str,
        action: str,
        entity_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> str:
        """Append a tamper-evident event to the hash-chained audit log."""
        ts = datetime.now(timezone.utc).isoformat()
        ent = str(entity_id or "")
        safe_details = {
            k: redact_secrets(v) if isinstance(v, str) else v
            for k, v in (details or {}).items()
            if k.lower() not in ("password", "api_key", "token", "secret", "customer_name")
        }
        details_json = json.dumps(safe_details, sort_keys=True, ensure_ascii=False)

        with self._connect() as conn:
            row = conn.execute(
                "SELECT row_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["row_hash"] if row else "GENESIS"
            row_hash = self._compute_hash(ts, actor, action, ent, details_json, prev_hash)
            conn.execute(
                """
                INSERT INTO audit_events (ts, actor, action, entity_id, details_json, prev_hash, row_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, action, ent, details_json, prev_hash, row_hash),
            )
        return row_hash

    def verify_chain(self) -> dict[str, Any]:
        """Verify integrity of every row in the hash-chained audit_events table."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, actor, action, entity_id, details_json, prev_hash, row_hash "
                "FROM audit_events ORDER BY id ASC"
            ).fetchall()

        expected_prev = "GENESIS"
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "events_checked": len(rows),
                    "broken_at_id": r["id"],
                    "reason": "prev_hash mismatch",
                }
            recomputed = self._compute_hash(
                r["ts"], r["actor"], r["action"], r["entity_id"] or "", r["details_json"], r["prev_hash"]
            )
            if recomputed != r["row_hash"]:
                return {
                    "valid": False,
                    "events_checked": len(rows),
                    "broken_at_id": r["id"],
                    "reason": "row_hash mismatch (tampered payload)",
                }
            expected_prev = r["row_hash"]

        return {
            "valid": True,
            "events_checked": len(rows),
            "head_hash": expected_prev[:16] if rows else "GENESIS",
        }

    def record_decision_run(
        self,
        run_id: str,
        actor: str,
        entries: list[dict[str, Any]],
        summary: dict[str, Any],
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            for e in entries:
                dec = e["decision"]
                conn.execute(
                    """
                    INSERT INTO claims_decisions (
                        run_id, claim_id, shipment_id, decision, payout_amount,
                        policy_basis, reason, is_duplicate, masked_claim_text,
                        fraud_flags_json, decided_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        str(e["claim_id"]),
                        str(e.get("shipment_id") or ""),
                        str(dec["decision"]),
                        float(dec["payout_amount"]),
                        str(dec["policy_basis"]),
                        str(dec["reason"]),
                        1 if e.get("is_duplicate") else 0,
                        str(e.get("masked_claim_text") or ""),
                        json.dumps(e.get("fraud_flags") or []),
                        now,
                    ),
                )
        self.append_event(
            actor=actor,
            action="PIPELINE_RUN",
            entity_id=run_id,
            details={
                "claims_processed": summary.get("claims_processed"),
                "mode": summary.get("mode"),
                "counts": summary.get("decision_counts"),
                "total_payout_usd": summary.get("total_approved_payout_usd"),
            },
        )

    def save_review(
        self,
        claim_id: str,
        actor: str,
        actor_role: str,
        override_decision: str | None,
        note: str,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        clean_override = override_decision if override_decision in ("APPROVE", "DENY", "ESCALATE") else None
        clean_note = redact_secrets((note or "").strip())[:1000]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO review_overrides (claim_id, actor, actor_role, override_decision, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (claim_id, actor, actor_role, clean_override, clean_note, now),
            )
        self.append_event(
            actor=actor,
            action="REVIEW_SAVED",
            entity_id=claim_id,
            details={"role": actor_role, "override_decision": clean_override, "has_note": bool(clean_note)},
        )

    def create_user(self, username: str, password_hash: str, role: str = "handler") -> bool:
        """Insert a new user with parameterized SQL. Returns False if username exists."""
        if role not in ("viewer", "handler", "approver", "admin"):
            raise ValueError("Invalid role.")
        now = datetime.now(timezone.utc).isoformat()
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (username, password_hash, role, now),
                )
        except sqlite3.IntegrityError:
            return False
        self.append_event(
            actor=username,
            action="USER_SIGNUP",
            entity_id=username,
            details={"role": role},
        )
        return True

    def get_user(self, username: str) -> dict[str, Any] | None:
        """Look up a user by exact username."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT username, password_hash, role, created_at FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row:
            return None
        return {
            "username": row["username"],
            "hash": row["password_hash"],
            "role": row["role"],
            "created_at": row["created_at"],
        }

    def list_users_public(self) -> list[dict[str, Any]]:
        """Return usernames and roles only (never password hashes)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT username, role, created_at FROM users ORDER BY id ASC"
            ).fetchall()
        return [
            {"username": r["username"], "role": r["role"], "created_at": r["created_at"]}
            for r in rows
        ]

    def get_reviews_for_claims(self, claim_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Batch-fetch latest review overrides in a single SQL query (prevents N+1 queries)."""
        if not claim_ids:
            return {}
        placeholders = ",".join("?" for _ in claim_ids)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT r.* FROM review_overrides r
                INNER JOIN (
                    SELECT claim_id, MAX(id) AS max_id
                    FROM review_overrides
                    WHERE claim_id IN ({placeholders})
                    GROUP BY claim_id
                ) m ON r.id = m.max_id
                """,
                tuple(claim_ids),
            ).fetchall()
        return {
            r["claim_id"]: {
                "overrideDecision": r["override_decision"] or "",
                "note": r["note"] or "",
                "actor": r["actor"],
                "role": r["actor_role"],
                "updated_at": r["created_at"],
            }
            for r in rows
        }

    def get_latest_reviews(self) -> dict[str, dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT r.* FROM review_overrides r
                INNER JOIN (
                    SELECT claim_id, MAX(id) AS max_id FROM review_overrides GROUP BY claim_id
                ) m ON r.id = m.max_id
                """
            ).fetchall()
        return {
            r["claim_id"]: {
                "overrideDecision": r["override_decision"] or "",
                "note": r["note"] or "",
                "actor": r["actor"],
                "role": r["actor_role"],
                "updated_at": r["created_at"],
            }
            for r in rows
        }

    def get_recent_events(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, actor, action, entity_id, details_json, row_hash "
                "FROM audit_events ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "ts": r["ts"],
                "actor": r["actor"],
                "action": r["action"],
                "entity_id": r["entity_id"],
                "details": json.loads(r["details_json"]),
                "row_hash_short": r["row_hash"][:12],
            }
            for r in rows
        ]

    def create_backup(self, backup_dir: Path | None = None) -> dict[str, Any]:
        """Create a consistent SQLite backup (encrypted with Fernet if key configured)."""
        target_dir = Path(backup_dir) if backup_dir else (self.db_path.parent / "backups")
        target_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        raw_bak = target_dir / f"claims_audit_{stamp}.db"

        src = self._raw_connect()
        dst = sqlite3.connect(str(raw_bak))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        enc_key = get_encryption_key()
        encrypted = False
        final_path = raw_bak
        if enc_key is not None:
            compressed = gzip.compress(raw_bak.read_bytes())
            ciphertext = encrypt_bytes(compressed, enc_key)
            final_path = target_dir / f"claims_audit_{stamp}.db.gz.enc"
            final_path.write_bytes(ciphertext)
            raw_bak.unlink(missing_ok=True)
            encrypted = True

        sha = hashlib.sha256(final_path.read_bytes()).hexdigest()
        (final_path.with_suffix(final_path.suffix + ".sha256")).write_text(
            f"{sha}  {final_path.name}\n", encoding="utf-8"
        )
        self.append_event(
            actor="system",
            action="DB_BACKUP_CREATED",
            entity_id=final_path.name,
            details={"encrypted": encrypted, "sha256_short": sha[:16]},
        )
        return {
            "backup_file": final_path.name,
            "encrypted": encrypted,
            "size_bytes": final_path.stat().st_size,
            "sha256": sha,
        }
