"""Production infrastructure primitives for Northline Parcels Claims AI.

Provides:
- CacheBackend: Redis cache (via REDIS_URL) with automatic thread-safe TTL in-memory fallback
- CircuitBreaker: Protects external Gemini API calls from cascading failures
- IdempotencyStore: Prevents duplicate writes/LLM runs when clients retry with Idempotency-Key
- BackgroundJobQueue: ThreadPoolExecutor queue for non-blocking async CSV pipeline runs
- LatencyTracker: Rolling P50 / P95 / P99 latency monitoring + structured request tracing
- AutoBackupScheduler: Periodic background SQLite backups with retention pruning
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

try:
    import redis as _redis_pkg  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    _redis_pkg = None


# ---------------------------------------------------------------------------
# 1. Redis Cache with Thread-Safe In-Memory TTL Fallback
# ---------------------------------------------------------------------------
class CacheBackend:
    """Uses Redis when REDIS_URL is reachable; falls back cleanly to in-memory TTL cache."""

    def __init__(self, redis_url: str | None = None, default_ttl: int = 120):
        self.default_ttl = default_ttl
        self._lock = threading.Lock()
        self._mem: dict[str, tuple[float, str]] = {}
        self._client = None
        self.backend_name = "memory"

        url = (redis_url if redis_url is not None else os.getenv("REDIS_URL", "")).strip()
        if url and _redis_pkg is not None:
            try:
                client = _redis_pkg.Redis.from_url(url, socket_timeout=1.5, socket_connect_timeout=1.5, decode_responses=True)
                client.ping()
                self._client = client
                self.backend_name = "redis"
            except Exception:
                self._client = None
                self.backend_name = "memory"

    def get_json(self, key: str) -> Any | None:
        if self._client is not None:
            try:
                raw = self._client.get(key)
                return json.loads(raw) if raw is not None else None
            except Exception:
                pass
        now = time.monotonic()
        with self._lock:
            item = self._mem.get(key)
            if not item:
                return None
            exp, raw = item
            if exp < now:
                self._mem.pop(key, None)
                return None
            return json.loads(raw)

    def set_json(self, key: str, value: Any, ttl: int | None = None) -> None:
        ttl_s = ttl if ttl is not None else self.default_ttl
        raw = json.dumps(value)
        if self._client is not None:
            try:
                self._client.setex(key, ttl_s, raw)
                return
            except Exception:
                pass
        with self._lock:
            self._mem[key] = (time.monotonic() + ttl_s, raw)

    def delete_prefix(self, prefix: str) -> None:
        if self._client is not None:
            try:
                keys = list(self._client.scan_iter(match=f"{prefix}*"))
                if keys:
                    self._client.delete(*keys)
            except Exception:
                pass
        with self._lock:
            for k in [k for k in self._mem if k.startswith(prefix)]:
                self._mem.pop(k, None)


# ---------------------------------------------------------------------------
# 2. Circuit Breaker (CLOSED -> OPEN -> HALF_OPEN -> CLOSED)
# ---------------------------------------------------------------------------
class CircuitBreakerOpenError(RuntimeError):
    """Raised when a circuit breaker is OPEN and rejects fast."""


class CircuitBreaker:
    """Protects external API calls against repeated failures or timeouts."""

    def __init__(self, failure_threshold: int = 3, recovery_timeout_sec: float = 30.0):
        self.failure_threshold = failure_threshold
        self.recovery_timeout_sec = recovery_timeout_sec
        self._lock = threading.Lock()
        self._state = "CLOSED"
        self._failures = 0
        self._opened_at = 0.0

    @property
    def state(self) -> str:
        with self._lock:
            if self._state == "OPEN" and (time.monotonic() - self._opened_at) >= self.recovery_timeout_sec:
                self._state = "HALF_OPEN"
            return self._state

    def call(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        st = self.state
        if st == "OPEN":
            raise CircuitBreakerOpenError("External AI circuit breaker is OPEN; failing fast to human review.")
        try:
            res = fn(*args, **kwargs)
        except Exception:
            self._record_failure()
            raise
        self._record_success()
        return res

    def _record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._state = "CLOSED"

    def _record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.failure_threshold or self._state == "HALF_OPEN":
                self._state = "OPEN"
                self._opened_at = time.monotonic()

    def status(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "consecutive_failures": self._failures,
            "failure_threshold": self.failure_threshold,
            "recovery_timeout_sec": self.recovery_timeout_sec,
        }


# ---------------------------------------------------------------------------
# 3. Idempotency Key Store
# ---------------------------------------------------------------------------
class IdempotencyStore:
    """Caches POST responses by Idempotency-Key + actor + path to prevent duplicate execution."""

    def __init__(self, cache: CacheBackend, ttl_seconds: int = 600):
        self.cache = cache
        self.ttl_seconds = ttl_seconds

    def _cache_key(self, actor: str, path: str, idem_key: str) -> str:
        return f"idem:{actor}:{path}:{idem_key}"

    def get(self, actor: str, path: str, idem_key: str | None) -> tuple[int, Any] | None:
        if not idem_key:
            return None
        hit = self.cache.get_json(self._cache_key(actor, path, idem_key))
        if not hit:
            return None
        return int(hit["status"]), hit["body"]

    def set(self, actor: str, path: str, idem_key: str | None, status: int, body: Any) -> None:
        if not idem_key:
            return
        self.cache.set_json(
            self._cache_key(actor, path, idem_key),
            {"status": status, "body": body},
            ttl=self.ttl_seconds,
        )


# ---------------------------------------------------------------------------
# 4. Background Job Queue (ThreadPoolExecutor)
# ---------------------------------------------------------------------------
class BackgroundJobQueue:
    """Executes heavy CSV pipeline runs asynchronously in a worker pool."""

    def __init__(self, max_workers: int = 2):
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="claims-job")
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def submit(self, fn: Callable[..., dict[str, Any]], pass_job_id: bool = False) -> str:
        job_id = f"JOB-{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._jobs[job_id] = {
                "job_id": job_id,
                "status": "QUEUED",
                "created_at": time.time(),
                "progress": None,
                "result": None,
                "error": None,
            }

        def _runner() -> None:
            with self._lock:
                self._jobs[job_id]["status"] = "RUNNING"
            try:
                res = fn(job_id) if pass_job_id else fn()
                with self._lock:
                    self._jobs[job_id]["status"] = "COMPLETED"
                    self._jobs[job_id]["result"] = res
            except Exception as err:
                with self._lock:
                    self._jobs[job_id]["status"] = "FAILED"
                    self._jobs[job_id]["error"] = f"{type(err).__name__}: {err}"

        self._pool.submit(_runner)
        return job_id

    def update_progress(self, job_id: str, done: int, total: int) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["progress"] = {"done": int(done), "total": int(total)}

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False)


# ---------------------------------------------------------------------------
# 5. Latency Tracker (P50 / P95 / P99)
# ---------------------------------------------------------------------------
class LatencyTracker:
    """Tracks recent request latencies in milliseconds and exposes percentiles."""

    def __init__(self, max_samples: int = 1000):
        self._lock = threading.Lock()
        self._samples: deque[float] = deque(maxlen=max_samples)

    def record(self, duration_ms: float) -> None:
        with self._lock:
            self._samples.append(round(float(duration_ms), 2))

    def summary(self) -> dict[str, Any]:
        with self._lock:
            vals = sorted(self._samples)
        if not vals:
            return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}

        def pct(p: float) -> float:
            idx = min(len(vals) - 1, max(0, int(math.ceil((p / 100.0) * len(vals))) - 1))
            return round(vals[idx], 2)

        return {
            "count": len(vals),
            "p50_ms": pct(50),
            "p95_ms": pct(95),
            "p99_ms": pct(99),
            "max_ms": round(vals[-1], 2),
        }


# ---------------------------------------------------------------------------
# 6. Automatic Periodic Backup Scheduler
# ---------------------------------------------------------------------------
class AutoBackupScheduler:
    """Runs periodic SQLite backups in a background daemon thread with retention pruning."""

    def __init__(self, db_factory: Callable[[], Any], interval_seconds: int = 3600, keep_last: int = 10):
        self._db_factory = db_factory
        self._interval = max(60, interval_seconds)
        self._keep_last = max(1, keep_last)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return

        def _loop() -> None:
            while not self._stop.wait(self._interval):
                try:
                    db = self._db_factory()
                    db.create_backup()
                    self._prune(Path(db.db_path).parent / "backups")
                except Exception:
                    pass

        self._thread = threading.Thread(target=_loop, daemon=True, name="auto-backup")
        self._thread.start()

    def _prune(self, backup_dir: Path) -> None:
        if not backup_dir.exists():
            return
        files = sorted(
            [p for p in backup_dir.glob("claims_audit_*") if not p.name.endswith(".sha256")],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for old in files[self._keep_last :]:
            old.unlink(missing_ok=True)
            old.with_suffix(old.suffix + ".sha256").unlink(missing_ok=True)

    def stop(self) -> None:
        self._stop.set()
