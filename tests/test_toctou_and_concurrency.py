"""Tests for optimistic state_version TOCTOU defense, SQLite WAL mode, and concurrent race protection."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from guardkernel import (
    DecisionAction,
    FinancialRiskKernel,
    InMemoryLedger,
    InMemoryStateStore,
    SQLiteLedger,
    SQLiteStateStore,
    ToolProposal,
    load_policy,
)
from guardkernel.ledger import AccountRecord, PayeeRecord


def test_optimistic_state_version_blocks_toctou_race() -> None:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    ledger = InMemoryLedger()
    ledger.upsert_account(
        AccountRecord("acct_tv", "usr_tv", Decimal("1000.00"), Decimal("500.00"), state_version=1)
    )
    ledger.upsert_payee(PayeeRecord("payee_tv", "usr_tv", "US", now - timedelta(days=30), verified=True))
    kernel = FinancialRiskKernel(policy=load_policy(), ledger=ledger)

    # First payout at matching state_version=1 -> ALLOW, increments state_version to 2
    first = kernel.evaluate(
        ToolProposal(
            timestamp=now,
            tool_name="create_payout",
            agent_role="ops_agent",
            user_id="usr_tv",
            account_id="acct_tv",
            payee_id="payee_tv",
            amount=Decimal("100.00"),
            expected_state_version=1,
            idempotency_key="idem_tv_1",
        )
    )
    assert first.action == DecisionAction.ALLOW
    acct = ledger.get_account("acct_tv")
    assert acct is not None and acct.state_version == 2

    # Concurrent worker still holding stale state_version=1 -> BLOCK: STATE_VERSION_CONFLICT_TOCTOU
    stale = kernel.evaluate(
        ToolProposal(
            timestamp=now + timedelta(seconds=1),
            tool_name="create_payout",
            agent_role="ops_agent",
            user_id="usr_tv",
            account_id="acct_tv",
            payee_id="payee_tv",
            amount=Decimal("100.00"),
            expected_state_version=1,
            idempotency_key="idem_tv_2",
        )
    )
    assert stale.action == DecisionAction.BLOCK
    assert "STATE_VERSION_CONFLICT_TOCTOU" in stale.reason_codes


@pytest.mark.parametrize("use_sqlite", [False, True])
def test_concurrent_double_spend_prevented_atomically(tmp_path: Path, use_sqlite: bool) -> None:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    if use_sqlite:
        ledger_path = tmp_path / "race_ledger.sqlite"
        state_path = tmp_path / "race_state.sqlite"
        ledger: InMemoryLedger | SQLiteLedger = SQLiteLedger(ledger_path)
        state_store: InMemoryStateStore | SQLiteStateStore = SQLiteStateStore(state_path)
        # Verify WAL journal mode is active on file-backed SQLite databases
        with sqlite3.connect(str(ledger_path)) as conn:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        with sqlite3.connect(str(state_path)) as conn:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    else:
        ledger = InMemoryLedger()
        state_store = InMemoryStateStore()

    ledger.upsert_account(AccountRecord("acct_race", "usr_race", Decimal("300.00"), Decimal("500.00")))
    ledger.upsert_payee(PayeeRecord("payee_race", "usr_race", "US", now - timedelta(days=30), verified=True))

    policy = load_policy()
    # Raise session cap so the ONLY bottleneck is live balance ($300 vs 6x $200 concurrent payouts)
    policy = policy.model_copy(
        update={
            "velocity_windows": policy.velocity_windows.model_copy(
                update={
                    "session": policy.velocity_windows.session.model_copy(
                        update={"max_count": 20, "max_amount": Decimal("5000.00")}
                    ),
                    "user": policy.velocity_windows.user.model_copy(
                        update={"max_count": 20, "max_amount": Decimal("5000.00")}
                    ),
                }
            )
        }
    )
    kernel = FinancialRiskKernel(policy=policy, ledger=ledger, state_store=state_store)

    barrier = threading.Barrier(6)
    results: list[DecisionAction] = []
    res_lock = threading.Lock()

    def _worker(idx: int) -> None:
        barrier.wait()
        dec = kernel.evaluate(
            ToolProposal(
                timestamp=now + timedelta(milliseconds=idx),
                tool_name="create_payout",
                agent_role="ops_agent",
                session_id=f"sess_r_{idx}",
                user_id="usr_race",
                account_id="acct_race",
                payee_id="payee_race",
                amount=Decimal("200.00"),
                idempotency_key=f"idem_race_{idx}",
            )
        )
        with res_lock:
            results.append(dec.action)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count(DecisionAction.ALLOW) == 1
    assert results.count(DecisionAction.BLOCK) == 5
    acct = ledger.get_account("acct_race")
    assert acct is not None and acct.balance == Decimal("100.00")

    if isinstance(ledger, SQLiteLedger):
        ledger.close()
    if isinstance(state_store, SQLiteStateStore):
        state_store.close()


def test_shared_sqlite_file_between_ledger_and_state_store_never_deadlocks(tmp_path: Path) -> None:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    shared_db = tmp_path / "shared_kernel.sqlite"
    ledger = SQLiteLedger(shared_db)
    state_store = SQLiteStateStore(shared_db)
    ledger.upsert_account(AccountRecord("acct_sh", "usr_sh", Decimal("350.00"), Decimal("1000.00")))
    ledger.upsert_payee(PayeeRecord("payee_sh", "usr_sh", "US", now - timedelta(days=30), verified=True))

    kernel = FinancialRiskKernel(policy=load_policy(), ledger=ledger, state_store=state_store)
    barrier = threading.Barrier(4)
    actions: list[DecisionAction] = []
    lock = threading.Lock()

    def _run(i: int) -> None:
        barrier.wait()
        dec = kernel.evaluate(
            ToolProposal(
                timestamp=now + timedelta(milliseconds=i),
                tool_name="create_payout",
                agent_role="ops_agent",
                session_id=f"sess_sh_{i}",
                user_id="usr_sh",
                account_id="acct_sh",
                payee_id="payee_sh",
                amount=Decimal("200.00"),
                idempotency_key=f"idem_sh_{i}",
            )
        )
        with lock:
            actions.append(dec.action)

    threads = [threading.Thread(target=_run, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert actions.count(DecisionAction.ALLOW) == 1
    assert actions.count(DecisionAction.BLOCK) == 3
    acct = ledger.get_account("acct_sh")
    assert acct is not None and acct.balance == Decimal("150.00")

    state_store.close()
    ledger.close()
