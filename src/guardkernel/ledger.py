"""Ground-truth financial ledger backend (Protocol, InMemoryLedger, SQLiteLedger with WAL & transactions).

All monetary values are stored and returned as exact Decimal instances.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Protocol, runtime_checkable

from guardkernel.models import TelemetrySnapshot, to_decimal, utc_now


@dataclass(frozen=True)
class OrderRecord:
    """Authoritative order record in merchant/ERP ledger."""

    order_id: str
    user_id: str
    account_id: str
    amount: Decimal
    currency: str
    payment_method_id: str
    refunded_amount: Decimal = Decimal("0.00")
    return_verified: bool = False
    dispute_open: bool = False
    created_at: datetime = field(default_factory=utc_now)
    tenant_id: str = "tenant_default"
    state_version: int = 1


@dataclass(frozen=True)
class AccountRecord:
    """Authoritative customer/merchant financial account."""

    account_id: str
    user_id: str
    balance: Decimal
    credit_limit: Decimal
    currency: str = "USD"
    ato_risk_score: Decimal = Decimal("0.00")
    last_credit_escalation_at: datetime | None = None
    tenant_id: str = "tenant_default"
    frozen: bool = False
    state_version: int = 1


@dataclass(frozen=True)
class PayeeRecord:
    """Authoritative payout recipient / bank account entity."""

    payee_id: str
    user_id: str
    corridor: str
    added_at: datetime
    verified: bool = True
    tenant_id: str = "tenant_default"
    sanctioned: bool = False


@runtime_checkable
class LedgerBackend(Protocol):
    """Protocol for integrating Stripe, Adyen, NetSuite, or custom ERP databases."""

    def get_order(self, order_id: str) -> OrderRecord | None: ...

    def get_account(self, account_id: str) -> AccountRecord | None: ...

    def get_payee(self, payee_id: str) -> PayeeRecord | None: ...

    def upsert_order(self, order: OrderRecord) -> None: ...

    def upsert_account(self, account: AccountRecord) -> None: ...

    def upsert_payee(self, payee: PayeeRecord) -> None: ...

    def record_refund(self, order_id: str, amount: Decimal) -> OrderRecord: ...

    def record_payout(self, account_id: str, amount: Decimal) -> AccountRecord: ...

    def update_credit_limit(
        self, account_id: str, new_limit: Decimal, at: datetime | None = None
    ) -> AccountRecord: ...

    def build_snapshot(
        self,
        *,
        account_id: str | None = None,
        order_id: str | None = None,
        payee_id: str | None = None,
        now: datetime | None = None,
    ) -> TelemetrySnapshot: ...

    def transaction(self) -> AbstractContextManager[None]: ...


class InMemoryLedger:
    """Thread-safe in-memory ground-truth ledger with atomic locking and state_version tracking."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._orders: dict[str, OrderRecord] = {}
        self._accounts: dict[str, AccountRecord] = {}
        self._payees: dict[str, PayeeRecord] = {}

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Acquire exclusive re-entrant lock across snapshot -> check -> commit."""
        with self._lock:
            yield

    def get_order(self, order_id: str) -> OrderRecord | None:
        with self._lock:
            return self._orders.get(order_id)

    def get_account(self, account_id: str) -> AccountRecord | None:
        with self._lock:
            return self._accounts.get(account_id)

    def get_payee(self, payee_id: str) -> PayeeRecord | None:
        with self._lock:
            return self._payees.get(payee_id)

    def upsert_order(self, order: OrderRecord) -> None:
        with self._lock:
            self._orders[order.order_id] = order

    def upsert_account(self, account: AccountRecord) -> None:
        with self._lock:
            self._accounts[account.account_id] = account

    def upsert_payee(self, payee: PayeeRecord) -> None:
        with self._lock:
            self._payees[payee.payee_id] = payee

    def record_refund(self, order_id: str, amount: Decimal) -> OrderRecord:
        with self._lock:
            order = self._orders.get(order_id)
            if order is None:
                raise KeyError(f"Unknown order_id: {order_id}")
            amt = to_decimal(amount)
            updated = OrderRecord(
                order_id=order.order_id,
                user_id=order.user_id,
                account_id=order.account_id,
                amount=order.amount,
                currency=order.currency,
                payment_method_id=order.payment_method_id,
                refunded_amount=order.refunded_amount + amt,
                return_verified=order.return_verified,
                dispute_open=order.dispute_open,
                created_at=order.created_at,
                tenant_id=order.tenant_id,
                state_version=order.state_version + 1,
            )
            self._orders[order_id] = updated
            return updated

    def record_payout(self, account_id: str, amount: Decimal) -> AccountRecord:
        with self._lock:
            acct = self._accounts.get(account_id)
            if acct is None:
                raise KeyError(f"Unknown account_id: {account_id}")
            amt = to_decimal(amount)
            updated = AccountRecord(
                account_id=acct.account_id,
                user_id=acct.user_id,
                balance=acct.balance - amt,
                credit_limit=acct.credit_limit,
                currency=acct.currency,
                ato_risk_score=acct.ato_risk_score,
                last_credit_escalation_at=acct.last_credit_escalation_at,
                tenant_id=acct.tenant_id,
                frozen=acct.frozen,
                state_version=acct.state_version + 1,
            )
            self._accounts[account_id] = updated
            return updated

    def update_credit_limit(
        self, account_id: str, new_limit: Decimal, at: datetime | None = None
    ) -> AccountRecord:
        with self._lock:
            acct = self._accounts.get(account_id)
            if acct is None:
                raise KeyError(f"Unknown account_id: {account_id}")
            ts = at or utc_now()
            updated = AccountRecord(
                account_id=acct.account_id,
                user_id=acct.user_id,
                balance=acct.balance,
                credit_limit=to_decimal(new_limit),
                currency=acct.currency,
                ato_risk_score=acct.ato_risk_score,
                last_credit_escalation_at=ts,
                tenant_id=acct.tenant_id,
                frozen=acct.frozen,
                state_version=acct.state_version + 1,
            )
            self._accounts[account_id] = updated
            return updated

    def build_snapshot(
        self,
        *,
        account_id: str | None = None,
        order_id: str | None = None,
        payee_id: str | None = None,
        now: datetime | None = None,
    ) -> TelemetrySnapshot:
        with self._lock:
            ts = now or utc_now()
            acct = self._accounts.get(account_id) if account_id else None
            order = self._orders.get(order_id) if order_id else None
            payee = self._payees.get(payee_id) if payee_id else None
            if acct is None and order is not None:
                acct = self._accounts.get(order.account_id)
            payee_age: int | None = None
            if payee is not None:
                delta = ts - payee.added_at
                payee_age = max(0, int(delta.total_seconds()))
            tenant = (
                order.tenant_id
                if order is not None
                else acct.tenant_id
                if acct is not None
                else payee.tenant_id
                if payee is not None
                else "tenant_default"
            )
            version = (
                order.state_version if order is not None else acct.state_version if acct is not None else 0
            )
            return TelemetrySnapshot(
                captured_at=ts,
                tenant_id=tenant,
                state_version=version,
                account_id=acct.account_id if acct else account_id,
                account_balance=acct.balance if acct else Decimal("0.00"),
                credit_limit=acct.credit_limit if acct else Decimal("0.00"),
                order_amount=order.amount if order else None,
                already_refunded=order.refunded_amount if order else Decimal("0.00"),
                order_currency=order.currency if order else None,
                original_payment_method=order.payment_method_id if order else None,
                return_verified=order.return_verified if order else False,
                payee_age_seconds=payee_age,
                account_ato_risk=acct.ato_risk_score if acct else Decimal("0.00"),
                last_credit_escalation_at=acct.last_credit_escalation_at if acct else None,
                account_owner_user_id=acct.user_id if acct else None,
                order_owner_user_id=order.user_id if order else None,
                payee_owner_user_id=payee.user_id if payee else None,
                payee_corridor=payee.corridor if payee else None,
                payee_sanctioned=payee.sanctioned if payee else False,
                account_frozen=acct.frozen if acct else False,
            )


class SQLiteLedger:
    """SQLite-backed ground-truth ledger with WAL mode, BEGIN IMMEDIATE transactions, and exact Decimal strings."""

    def __init__(self, db_path: str | Path = ":memory:", *, busy_timeout_ms: int = 5000) -> None:
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._is_memory = str(db_path) == ":memory:"
        self._db_path_resolved: Path | None = None if self._is_memory else Path(db_path).resolve()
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

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Atomic SQLite BEGIN IMMEDIATE transaction (re-entrant within the same thread)."""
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
                CREATE TABLE IF NOT EXISTS orders (
                    order_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    amount TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    payment_method_id TEXT NOT NULL,
                    refunded_amount TEXT NOT NULL,
                    return_verified INTEGER NOT NULL,
                    dispute_open INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
                    state_version INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    balance TEXT NOT NULL,
                    credit_limit TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    ato_risk_score TEXT NOT NULL,
                    last_credit_escalation_at TEXT,
                    tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
                    frozen INTEGER NOT NULL DEFAULT 0,
                    state_version INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS payees (
                    payee_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    corridor TEXT NOT NULL,
                    added_at TEXT NOT NULL,
                    verified INTEGER NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
                    sanctioned INTEGER NOT NULL DEFAULT 0
                )
                """
            )

    @staticmethod
    def _dt_to_str(dt: datetime) -> str:
        return dt.astimezone(UTC).isoformat()

    @staticmethod
    def _str_to_dt(raw: str) -> datetime:
        parsed = datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)

    def get_order(self, order_id: str) -> OrderRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
            if row is None:
                return None
            return OrderRecord(
                order_id=row["order_id"],
                user_id=row["user_id"],
                account_id=row["account_id"],
                amount=Decimal(row["amount"]),
                currency=row["currency"],
                payment_method_id=row["payment_method_id"],
                refunded_amount=Decimal(row["refunded_amount"]),
                return_verified=bool(row["return_verified"]),
                dispute_open=bool(row["dispute_open"]),
                created_at=self._str_to_dt(row["created_at"]),
                tenant_id=row["tenant_id"],
                state_version=int(row["state_version"]),
            )

    def get_account(self, account_id: str) -> AccountRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
            if row is None:
                return None
            esc = row["last_credit_escalation_at"]
            return AccountRecord(
                account_id=row["account_id"],
                user_id=row["user_id"],
                balance=Decimal(row["balance"]),
                credit_limit=Decimal(row["credit_limit"]),
                currency=row["currency"],
                ato_risk_score=Decimal(row["ato_risk_score"]),
                last_credit_escalation_at=self._str_to_dt(esc) if esc else None,
                tenant_id=row["tenant_id"],
                frozen=bool(row["frozen"]),
                state_version=int(row["state_version"]),
            )

    def get_payee(self, payee_id: str) -> PayeeRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM payees WHERE payee_id = ?", (payee_id,)).fetchone()
            if row is None:
                return None
            return PayeeRecord(
                payee_id=row["payee_id"],
                user_id=row["user_id"],
                corridor=row["corridor"],
                added_at=self._str_to_dt(row["added_at"]),
                verified=bool(row["verified"]),
                tenant_id=row["tenant_id"],
                sanctioned=bool(row["sanctioned"]),
            )

    def upsert_order(self, order: OrderRecord) -> None:
        with self.transaction():
            self._conn.execute(
                """
                INSERT OR REPLACE INTO orders
                (order_id, user_id, account_id, amount, currency, payment_method_id,
                 refunded_amount, return_verified, dispute_open, created_at, tenant_id, state_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    order.order_id,
                    order.user_id,
                    order.account_id,
                    str(order.amount),
                    order.currency,
                    order.payment_method_id,
                    str(order.refunded_amount),
                    int(order.return_verified),
                    int(order.dispute_open),
                    self._dt_to_str(order.created_at),
                    order.tenant_id,
                    int(order.state_version),
                ),
            )

    def upsert_account(self, account: AccountRecord) -> None:
        with self.transaction():
            self._conn.execute(
                """
                INSERT OR REPLACE INTO accounts
                (account_id, user_id, balance, credit_limit, currency,
                 ato_risk_score, last_credit_escalation_at, tenant_id, frozen, state_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    account.account_id,
                    account.user_id,
                    str(account.balance),
                    str(account.credit_limit),
                    account.currency,
                    str(account.ato_risk_score),
                    (
                        self._dt_to_str(account.last_credit_escalation_at)
                        if account.last_credit_escalation_at
                        else None
                    ),
                    account.tenant_id,
                    int(account.frozen),
                    int(account.state_version),
                ),
            )

    def upsert_payee(self, payee: PayeeRecord) -> None:
        with self.transaction():
            self._conn.execute(
                """
                INSERT OR REPLACE INTO payees
                (payee_id, user_id, corridor, added_at, verified, tenant_id, sanctioned)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payee.payee_id,
                    payee.user_id,
                    payee.corridor,
                    self._dt_to_str(payee.added_at),
                    int(payee.verified),
                    payee.tenant_id,
                    int(payee.sanctioned),
                ),
            )

    def record_refund(self, order_id: str, amount: Decimal) -> OrderRecord:
        with self.transaction():
            order = self.get_order(order_id)
            if order is None:
                raise KeyError(f"Unknown order_id: {order_id}")
            updated = OrderRecord(
                order_id=order.order_id,
                user_id=order.user_id,
                account_id=order.account_id,
                amount=order.amount,
                currency=order.currency,
                payment_method_id=order.payment_method_id,
                refunded_amount=order.refunded_amount + to_decimal(amount),
                return_verified=order.return_verified,
                dispute_open=order.dispute_open,
                created_at=order.created_at,
                tenant_id=order.tenant_id,
                state_version=order.state_version + 1,
            )
            self.upsert_order(updated)
            return updated

    def record_payout(self, account_id: str, amount: Decimal) -> AccountRecord:
        with self.transaction():
            acct = self.get_account(account_id)
            if acct is None:
                raise KeyError(f"Unknown account_id: {account_id}")
            updated = AccountRecord(
                account_id=acct.account_id,
                user_id=acct.user_id,
                balance=acct.balance - to_decimal(amount),
                credit_limit=acct.credit_limit,
                currency=acct.currency,
                ato_risk_score=acct.ato_risk_score,
                last_credit_escalation_at=acct.last_credit_escalation_at,
                tenant_id=acct.tenant_id,
                frozen=acct.frozen,
                state_version=acct.state_version + 1,
            )
            self.upsert_account(updated)
            return updated

    def update_credit_limit(
        self, account_id: str, new_limit: Decimal, at: datetime | None = None
    ) -> AccountRecord:
        with self.transaction():
            acct = self.get_account(account_id)
            if acct is None:
                raise KeyError(f"Unknown account_id: {account_id}")
            updated = AccountRecord(
                account_id=acct.account_id,
                user_id=acct.user_id,
                balance=acct.balance,
                credit_limit=to_decimal(new_limit),
                currency=acct.currency,
                ato_risk_score=acct.ato_risk_score,
                last_credit_escalation_at=at or utc_now(),
                tenant_id=acct.tenant_id,
                frozen=acct.frozen,
                state_version=acct.state_version + 1,
            )
            self.upsert_account(updated)
            return updated

    def build_snapshot(
        self,
        *,
        account_id: str | None = None,
        order_id: str | None = None,
        payee_id: str | None = None,
        now: datetime | None = None,
    ) -> TelemetrySnapshot:
        with self._lock:
            ts = now or utc_now()
            acct = self.get_account(account_id) if account_id else None
            order = self.get_order(order_id) if order_id else None
            payee = self.get_payee(payee_id) if payee_id else None
            if acct is None and order is not None:
                acct = self.get_account(order.account_id)
            payee_age: int | None = None
            if payee is not None:
                payee_age = max(0, int((ts - payee.added_at).total_seconds()))
            tenant = (
                order.tenant_id
                if order is not None
                else acct.tenant_id
                if acct is not None
                else payee.tenant_id
                if payee is not None
                else "tenant_default"
            )
            version = (
                order.state_version if order is not None else acct.state_version if acct is not None else 0
            )
            return TelemetrySnapshot(
                captured_at=ts,
                tenant_id=tenant,
                state_version=version,
                account_id=acct.account_id if acct else account_id,
                account_balance=acct.balance if acct else Decimal("0.00"),
                credit_limit=acct.credit_limit if acct else Decimal("0.00"),
                order_amount=order.amount if order else None,
                already_refunded=order.refunded_amount if order else Decimal("0.00"),
                order_currency=order.currency if order else None,
                original_payment_method=order.payment_method_id if order else None,
                return_verified=order.return_verified if order else False,
                payee_age_seconds=payee_age,
                account_ato_risk=acct.ato_risk_score if acct else Decimal("0.00"),
                last_credit_escalation_at=acct.last_credit_escalation_at if acct else None,
                account_owner_user_id=acct.user_id if acct else None,
                order_owner_user_id=order.user_id if order else None,
                payee_owner_user_id=payee.user_id if payee else None,
                payee_corridor=payee.corridor if payee else None,
                payee_sanctioned=payee.sanctioned if payee else False,
                account_frozen=acct.frozen if acct else False,
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
