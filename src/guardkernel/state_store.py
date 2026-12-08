"""Sliding time-window blast-radius tracker, idempotency cache, approval nonces, and MCP pin store."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

from guardkernel.models import to_decimal


@dataclass(frozen=True)
class WindowUsage:
    """Count and cumulative base-currency monetary exposure in a sliding window."""

    count: int
    total_amount: Decimal


@dataclass(frozen=True)
class VelocityEvent:
    """Single recorded financial execution or hold event."""

    timestamp: datetime
    session_id: str
    agent_id: str
    user_id: str
    payee_id: str | None
    is_new_payee: bool
    tool_name: str
    amount: Decimal
    tenant_id: str = "tenant_default"
    parent_trace_id: str | None = None
    is_hold: bool = False
    normalized_amount_base: Decimal | None = None

    def effective_amount(self) -> Decimal:
        """Return base-currency normalized amount when set, else raw amount."""
        return self.normalized_amount_base if self.normalized_amount_base is not None else self.amount


@runtime_checkable
class StateStoreBackend(Protocol):
    """Protocol for sliding-window blast-radius state, idempotency, nonces, and MCP pins."""

    def transaction(self) -> AbstractContextManager[None]: ...

    def has_idempotency_key(self, key: str) -> bool: ...

    def mark_idempotency_key(self, key: str, proposal_id: str, at: datetime) -> None: ...

    def has_approval_nonce(self, nonce: str) -> bool: ...

    def mark_approval_nonce(self, nonce: str, proposal_id: str, at: datetime) -> None: ...

    def get_pinned_tool_hash(self, tool_name: str) -> str | None: ...

    def set_pinned_tool_hash(self, tool_name: str, tool_hash: str) -> None: ...

    def record_event(self, event: VelocityEvent) -> None: ...

    def query_usage(
        self,
        *,
        scope: str,
        scope_key: str | None,
        window_seconds: int,
        now: datetime,
    ) -> WindowUsage: ...

    def count_distinct_new_payees(
        self,
        *,
        user_id: str,
        window_seconds: int,
        now: datetime,
        include_payee_id: str | None = None,
    ) -> int: ...

    def count_distinct_senders_to_payee(
        self,
        *,
        payee_id: str,
        window_seconds: int,
        now: datetime,
        include_user_id: str | None = None,
    ) -> int: ...


class InMemoryStateStore:
    """Thread-safe in-memory sliding-window state store."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: list[VelocityEvent] = []
        self._idempotency: dict[str, str] = {}
        self._approval_nonces: dict[str, str] = {}
        self._tool_pins: dict[str, str] = {}

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            yield

    def has_idempotency_key(self, key: str) -> bool:
        with self._lock:
            return key in self._idempotency

    def mark_idempotency_key(self, key: str, proposal_id: str, at: datetime) -> None:
        with self._lock:
            self._idempotency[key] = proposal_id

    def has_approval_nonce(self, nonce: str) -> bool:
        with self._lock:
            return nonce in self._approval_nonces

    def mark_approval_nonce(self, nonce: str, proposal_id: str, at: datetime) -> None:
        with self._lock:
            self._approval_nonces[nonce] = proposal_id

    def get_pinned_tool_hash(self, tool_name: str) -> str | None:
        with self._lock:
            return self._tool_pins.get(tool_name)

    def set_pinned_tool_hash(self, tool_name: str, tool_hash: str) -> None:
        with self._lock:
            self._tool_pins[tool_name] = tool_hash

    def clear_pinned_tool_hash(self, tool_name: str) -> None:
        with self._lock:
            self._tool_pins.pop(tool_name, None)

    def record_event(self, event: VelocityEvent) -> None:
        with self._lock:
            self._events.append(event)

    def query_usage(
        self,
        *,
        scope: str,
        scope_key: str | None,
        window_seconds: int,
        now: datetime,
    ) -> WindowUsage:
        with self._lock:
            cutoff = now - timedelta(seconds=window_seconds)
            count = 0
            total = Decimal("0.00")
            for ev in self._events:
                if ev.timestamp < cutoff or ev.timestamp > now:
                    continue
                if scope == "approval_holds":
                    matched = ev.is_hold and (
                        scope_key is None or ev.session_id == scope_key or ev.agent_id == scope_key
                    )
                else:
                    if ev.is_hold:
                        continue
                    if scope == "global":
                        matched = True
                    elif scope == "session":
                        matched = ev.session_id == scope_key
                    elif scope == "agent":
                        matched = ev.agent_id == scope_key
                    elif scope == "user":
                        matched = ev.user_id == scope_key
                    elif scope == "new_payee":
                        matched = ev.is_new_payee and (
                            scope_key is None or ev.payee_id == scope_key or ev.user_id == scope_key
                        )
                    elif scope == "trace":
                        matched = ev.parent_trace_id is not None and ev.parent_trace_id == scope_key
                    elif scope == "payee_sink":
                        matched = ev.payee_id is not None and ev.payee_id == scope_key
                    elif scope == "tenant":
                        matched = ev.tenant_id == scope_key
                    else:
                        raise ValueError(f"Unknown velocity scope: {scope!r}")
                if matched:
                    count += 1
                    total += ev.effective_amount()
            return WindowUsage(count=count, total_amount=total)

    def count_distinct_new_payees(
        self,
        *,
        user_id: str,
        window_seconds: int,
        now: datetime,
        include_payee_id: str | None = None,
    ) -> int:
        with self._lock:
            cutoff = now - timedelta(seconds=window_seconds)
            payees = {
                ev.payee_id
                for ev in self._events
                if not ev.is_hold
                and ev.user_id == user_id
                and ev.is_new_payee
                and ev.payee_id is not None
                and cutoff <= ev.timestamp <= now
            }
            if include_payee_id is not None:
                payees.add(include_payee_id)
            return len(payees)

    def count_distinct_senders_to_payee(
        self,
        *,
        payee_id: str,
        window_seconds: int,
        now: datetime,
        include_user_id: str | None = None,
    ) -> int:
        with self._lock:
            cutoff = now - timedelta(seconds=window_seconds)
            senders = {
                ev.user_id
                for ev in self._events
                if not ev.is_hold and ev.payee_id == payee_id and cutoff <= ev.timestamp <= now
            }
            if include_user_id is not None:
                senders.add(include_user_id)
            return len(senders)


class SQLiteStateStore:
    """SQLite-backed sliding-window velocity, idempotency, nonce, and MCP pin store (WAL + BEGIN IMMEDIATE)."""

    def __init__(self, db_path: str | Path = ":memory:", *, busy_timeout_ms: int = 5000) -> None:
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._is_memory = str(db_path) == ":memory:"
        self._db_path_resolved: Path | None = None if self._is_memory else Path(db_path).resolve()
        self._shared_tx_fn: Callable[[], AbstractContextManager[None]] | None = None
        self._conn = sqlite3.connect(
            str(db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        if not self._is_memory:
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = NORMAL")
        self._init_schema()

    def _adopt_shared_connection(
        self,
        conn: sqlite3.Connection,
        lock: threading.RLock,
        tx_fn: Callable[[], AbstractContextManager[None]],
    ) -> None:
        """Share a single SQLite connection & transaction context when ledger and state store share a file."""
        if self._conn is conn:
            return
        old_conn = self._conn
        self._conn = conn
        self._lock = lock
        self._shared_tx_fn = tx_fn
        old_conn.close()
        self._init_schema()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        if self._shared_tx_fn is not None:
            with self._shared_tx_fn():
                yield
            return
        with self._lock:
            is_outer = self._tx_depth == 0
            if is_outer:
                self._conn.execute("BEGIN IMMEDIATE")
            self._tx_depth += 1
            try:
                yield
            except BaseException:
                self._tx_depth -= 1
                if is_outer:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                self._tx_depth -= 1
                if is_outer:
                    self._conn.execute("COMMIT")

    def _init_schema(self) -> None:
        with self.transaction():
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    key TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_nonces (
                    nonce TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mcp_tool_pins (
                    tool_name TEXT PRIMARY KEY,
                    tool_hash TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS velocity_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_epoch REAL NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    payee_id TEXT,
                    is_new_payee INTEGER NOT NULL,
                    tool_name TEXT NOT NULL,
                    amount TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
                    parent_trace_id TEXT,
                    is_hold INTEGER NOT NULL DEFAULT 0,
                    normalized_amount_base TEXT NOT NULL
                )
                """
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_vel_ts ON velocity_events(ts_epoch)")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vel_user ON velocity_events(user_id, ts_epoch)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vel_sess ON velocity_events(session_id, ts_epoch)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vel_payee ON velocity_events(payee_id, ts_epoch)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vel_trace ON velocity_events(parent_trace_id, ts_epoch)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vel_tenant ON velocity_events(tenant_id, ts_epoch)"
            )

    @staticmethod
    def _to_epoch(dt: datetime) -> float:
        return dt.astimezone(UTC).timestamp()

    def has_idempotency_key(self, key: str) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM idempotency_keys WHERE key = ?", (key,)).fetchone()
            return row is not None

    def mark_idempotency_key(self, key: str, proposal_id: str, at: datetime) -> None:
        with self.transaction():
            self._conn.execute(
                "INSERT OR IGNORE INTO idempotency_keys (key, proposal_id, created_at) VALUES (?, ?, ?)",
                (key, proposal_id, at.astimezone(UTC).isoformat()),
            )

    def has_approval_nonce(self, nonce: str) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM approval_nonces WHERE nonce = ?", (nonce,)).fetchone()
            return row is not None

    def mark_approval_nonce(self, nonce: str, proposal_id: str, at: datetime) -> None:
        with self.transaction():
            self._conn.execute(
                "INSERT OR IGNORE INTO approval_nonces (nonce, proposal_id, created_at) VALUES (?, ?, ?)",
                (nonce, proposal_id, at.astimezone(UTC).isoformat()),
            )

    def get_pinned_tool_hash(self, tool_name: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT tool_hash FROM mcp_tool_pins WHERE tool_name = ?", (tool_name,)
            ).fetchone()
            return str(row["tool_hash"]) if row is not None else None

    def set_pinned_tool_hash(self, tool_name: str, tool_hash: str) -> None:
        with self.transaction():
            self._conn.execute(
                "INSERT OR REPLACE INTO mcp_tool_pins (tool_name, tool_hash) VALUES (?, ?)",
                (tool_name, tool_hash),
            )

    def record_event(self, event: VelocityEvent) -> None:
        eff_amt = to_decimal(event.effective_amount())
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO velocity_events
                (ts_epoch, session_id, agent_id, user_id, payee_id, is_new_payee,
                 tool_name, amount, tenant_id, parent_trace_id, is_hold, normalized_amount_base)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self._to_epoch(event.timestamp),
                    event.session_id,
                    event.agent_id,
                    event.user_id,
                    event.payee_id,
                    int(event.is_new_payee),
                    event.tool_name,
                    str(to_decimal(event.amount)),
                    event.tenant_id,
                    event.parent_trace_id,
                    int(event.is_hold),
                    str(eff_amt),
                ),
            )

    def query_usage(
        self,
        *,
        scope: str,
        scope_key: str | None,
        window_seconds: int,
        now: datetime,
    ) -> WindowUsage:
        now_ep = self._to_epoch(now)
        cutoff_ep = now_ep - float(window_seconds)
        with self._lock:
            if scope == "approval_holds":
                if scope_key is None:
                    rows = self._conn.execute(
                        "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 1 AND ts_epoch BETWEEN ? AND ?",
                        (cutoff_ep, now_ep),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        """
                        SELECT normalized_amount_base AS amt FROM velocity_events
                        WHERE is_hold = 1 AND (session_id = ? OR agent_id = ?)
                          AND ts_epoch BETWEEN ? AND ?
                        """,
                        (scope_key, scope_key, cutoff_ep, now_ep),
                    ).fetchall()
            elif scope == "global":
                rows = self._conn.execute(
                    "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND ts_epoch BETWEEN ? AND ?",
                    (cutoff_ep, now_ep),
                ).fetchall()
            elif scope == "session":
                rows = self._conn.execute(
                    "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND session_id = ? AND ts_epoch BETWEEN ? AND ?",
                    (scope_key, cutoff_ep, now_ep),
                ).fetchall()
            elif scope == "agent":
                rows = self._conn.execute(
                    "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND agent_id = ? AND ts_epoch BETWEEN ? AND ?",
                    (scope_key, cutoff_ep, now_ep),
                ).fetchall()
            elif scope == "user":
                rows = self._conn.execute(
                    "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND user_id = ? AND ts_epoch BETWEEN ? AND ?",
                    (scope_key, cutoff_ep, now_ep),
                ).fetchall()
            elif scope == "new_payee":
                if scope_key is None:
                    rows = self._conn.execute(
                        "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND is_new_payee = 1 AND ts_epoch BETWEEN ? AND ?",
                        (cutoff_ep, now_ep),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        """
                        SELECT normalized_amount_base AS amt FROM velocity_events
                        WHERE is_hold = 0 AND is_new_payee = 1 AND (payee_id = ? OR user_id = ?)
                          AND ts_epoch BETWEEN ? AND ?
                        """,
                        (scope_key, scope_key, cutoff_ep, now_ep),
                    ).fetchall()
            elif scope == "trace":
                rows = self._conn.execute(
                    "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND parent_trace_id = ? AND ts_epoch BETWEEN ? AND ?",
                    (scope_key, cutoff_ep, now_ep),
                ).fetchall()
            elif scope == "payee_sink":
                rows = self._conn.execute(
                    "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND payee_id = ? AND ts_epoch BETWEEN ? AND ?",
                    (scope_key, cutoff_ep, now_ep),
                ).fetchall()
            elif scope == "tenant":
                rows = self._conn.execute(
                    "SELECT normalized_amount_base AS amt FROM velocity_events WHERE is_hold = 0 AND tenant_id = ? AND ts_epoch BETWEEN ? AND ?",
                    (scope_key, cutoff_ep, now_ep),
                ).fetchall()
            else:
                raise ValueError(f"Unknown velocity scope: {scope!r}")

            total = Decimal("0.00")
            for row in rows:
                total += Decimal(row["amt"])
            return WindowUsage(count=len(rows), total_amount=total)

    def count_distinct_new_payees(
        self,
        *,
        user_id: str,
        window_seconds: int,
        now: datetime,
        include_payee_id: str | None = None,
    ) -> int:
        now_ep = self._to_epoch(now)
        cutoff_ep = now_ep - float(window_seconds)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT DISTINCT payee_id
                FROM velocity_events
                WHERE is_hold = 0 AND user_id = ? AND is_new_payee = 1 AND payee_id IS NOT NULL
                  AND ts_epoch BETWEEN ? AND ?
                """,
                (user_id, cutoff_ep, now_ep),
            ).fetchall()
            payees = {str(r["payee_id"]) for r in rows}
            if include_payee_id is not None:
                payees.add(include_payee_id)
            return len(payees)

    def count_distinct_senders_to_payee(
        self,
        *,
        payee_id: str,
        window_seconds: int,
        now: datetime,
        include_user_id: str | None = None,
    ) -> int:
        now_ep = self._to_epoch(now)
        cutoff_ep = now_ep - float(window_seconds)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT DISTINCT user_id
                FROM velocity_events
                WHERE is_hold = 0 AND payee_id = ? AND ts_epoch BETWEEN ? AND ?
                """,
                (payee_id, cutoff_ep, now_ep),
            ).fetchall()
            senders = {str(r["user_id"]) for r in rows}
            if include_user_id is not None:
                senders.add(include_user_id)
            return len(senders)

    def close(self) -> None:
        with self._lock:
            if self._shared_tx_fn is None:
                self._conn.close()


class RedisStateStoreAdapter:
    """Zero-hard-dependency Redis adapter implementing StateStoreBackend via sorted sets.

    Accepts any redis-py compatible client (``exists``, ``set``, ``get``, ``hget``, ``hset``,
    ``zadd``, ``zrangebyscore``, optional ``zremrangebyscore``) so distributed multi-replica
    deployments share blast-radius state without adding ``redis`` to core package dependencies.
    """

    def __init__(
        self,
        client: Any,
        *,
        key_prefix: str = "gk:",
        retention_seconds: int = 86_400 * 7,
    ) -> None:
        self._client = client
        self._prefix = key_prefix
        self._retention_seconds = int(retention_seconds)
        self._lock = threading.RLock()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            yield

    def _k(self, suffix: str) -> str:
        return f"{self._prefix}{suffix}"

    def has_idempotency_key(self, key: str) -> bool:
        return bool(self._client.exists(self._k(f"idem:{key}")))

    def mark_idempotency_key(self, key: str, proposal_id: str, at: datetime) -> None:
        self._client.set(self._k(f"idem:{key}"), proposal_id)

    def has_approval_nonce(self, nonce: str) -> bool:
        return bool(self._client.exists(self._k(f"nonce:{nonce}")))

    def mark_approval_nonce(self, nonce: str, proposal_id: str, at: datetime) -> None:
        self._client.set(self._k(f"nonce:{nonce}"), proposal_id)

    def get_pinned_tool_hash(self, tool_name: str) -> str | None:
        raw = self._client.hget(self._k("mcp_pins"), tool_name)
        if raw is None:
            return None
        return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)

    def set_pinned_tool_hash(self, tool_name: str, tool_hash: str) -> None:
        self._client.hset(self._k("mcp_pins"), tool_name, tool_hash)

    def record_event(self, event: VelocityEvent) -> None:
        ts = event.timestamp.astimezone(UTC).timestamp()
        payload = json.dumps(
            {
                "event_id": uuid4().hex,
                "ts": ts,
                "session_id": event.session_id,
                "agent_id": event.agent_id,
                "user_id": event.user_id,
                "payee_id": event.payee_id,
                "is_new_payee": event.is_new_payee,
                "tool_name": event.tool_name,
                "amount": str(to_decimal(event.effective_amount())),
                "tenant_id": event.tenant_id,
                "parent_trace_id": event.parent_trace_id,
                "is_hold": event.is_hold,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        events_key = self._k("events")
        self._client.zadd(events_key, {payload: ts})
        if self._retention_seconds > 0 and hasattr(self._client, "zremrangebyscore"):
            self._client.zremrangebyscore(events_key, "-inf", ts - float(self._retention_seconds))

    def _window_events(self, window_seconds: int, now: datetime) -> list[dict[str, Any]]:
        now_ep = now.astimezone(UTC).timestamp()
        cutoff_ep = now_ep - float(window_seconds)
        raw_items = self._client.zrangebyscore(self._k("events"), cutoff_ep, now_ep)
        out: list[dict[str, Any]] = []
        for item in raw_items:
            text = item.decode("utf-8") if isinstance(item, bytes) else str(item)
            out.append(json.loads(text))
        return out

    def query_usage(
        self,
        *,
        scope: str,
        scope_key: str | None,
        window_seconds: int,
        now: datetime,
    ) -> WindowUsage:
        events = self._window_events(window_seconds, now)
        count = 0
        total = Decimal("0.00")
        for ev in events:
            is_hold = bool(ev.get("is_hold", False))
            if scope == "approval_holds":
                matched = is_hold and (
                    scope_key is None or ev.get("session_id") == scope_key or ev.get("agent_id") == scope_key
                )
            else:
                if is_hold:
                    continue
                if scope == "global":
                    matched = True
                elif scope == "session":
                    matched = ev.get("session_id") == scope_key
                elif scope == "agent":
                    matched = ev.get("agent_id") == scope_key
                elif scope == "user":
                    matched = ev.get("user_id") == scope_key
                elif scope == "new_payee":
                    matched = bool(ev.get("is_new_payee")) and (
                        scope_key is None or ev.get("payee_id") == scope_key or ev.get("user_id") == scope_key
                    )
                elif scope == "trace":
                    matched = ev.get("parent_trace_id") is not None and ev.get("parent_trace_id") == scope_key
                elif scope == "payee_sink":
                    matched = ev.get("payee_id") is not None and ev.get("payee_id") == scope_key
                elif scope == "tenant":
                    matched = ev.get("tenant_id") == scope_key
                else:
                    raise ValueError(f"Unknown velocity scope: {scope!r}")
            if matched:
                count += 1
                total += Decimal(str(ev["amount"]))
        return WindowUsage(count=count, total_amount=total)

    def count_distinct_new_payees(
        self,
        *,
        user_id: str,
        window_seconds: int,
        now: datetime,
        include_payee_id: str | None = None,
    ) -> int:
        events = self._window_events(window_seconds, now)
        payees = {
            ev["payee_id"]
            for ev in events
            if not ev.get("is_hold")
            and ev.get("user_id") == user_id
            and ev.get("is_new_payee")
            and ev.get("payee_id") is not None
        }
        if include_payee_id is not None:
            payees.add(include_payee_id)
        return len(payees)

    def count_distinct_senders_to_payee(
        self,
        *,
        payee_id: str,
        window_seconds: int,
        now: datetime,
        include_user_id: str | None = None,
    ) -> int:
        events = self._window_events(window_seconds, now)
        senders = {ev["user_id"] for ev in events if not ev.get("is_hold") and ev.get("payee_id") == payee_id}
        if include_user_id is not None:
            senders.add(include_user_id)
        return len(senders)
