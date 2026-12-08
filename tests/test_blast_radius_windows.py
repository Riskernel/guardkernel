"""Tests for 9-scope sliding-window blast-radius tracking across InMemory, SQLite, and Redis stores."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from guardkernel import (
    DecisionAction,
    FinancialRiskKernel,
    InMemoryLedger,
    InMemoryStateStore,
    RedisStateStoreAdapter,
    SQLiteStateStore,
    ToolProposal,
    load_policy,
)
from guardkernel.ledger import AccountRecord, OrderRecord, PayeeRecord


class _FakeRedisClient:
    """Minimal deterministic in-memory Redis client with real ZSET deduplication & score pruning."""

    def __init__(self) -> None:
        self._kv: dict[str, str] = {}
        self._hashes: dict[str, dict[str, str]] = {}
        self._zsets: dict[str, dict[str, float]] = {}

    def exists(self, key: str) -> int:
        return 1 if key in self._kv else 0

    def set(self, key: str, value: str) -> None:
        self._kv[key] = value

    def hget(self, name: str, key: str) -> str | None:
        return self._hashes.get(name, {}).get(key)

    def hset(self, name: str, key: str, value: str) -> None:
        self._hashes.setdefault(name, {})[key] = value

    def zadd(self, name: str, mapping: dict[str, float]) -> None:
        bucket = self._zsets.setdefault(name, {})
        for member, score in mapping.items():
            bucket[member] = float(score)

    def zrangebyscore(self, name: str, min_score: float, max_score: float) -> list[str]:
        return [m for m, s in self._zsets.get(name, {}).items() if min_score <= s <= max_score]

    def zremrangebyscore(self, name: str, min_score: float | str, max_score: float) -> int:
        bucket = self._zsets.get(name, {})
        lo = float("-inf") if min_score == "-inf" else float(min_score)
        to_del = [m for m, s in bucket.items() if lo <= s <= float(max_score)]
        for m in to_del:
            del bucket[m]
        return len(to_del)


def _make_store(kind: str, tmp_path: Path) -> Any:
    if kind == "memory":
        return InMemoryStateStore()
    if kind == "sqlite":
        return SQLiteStateStore(tmp_path / "state.sqlite")
    return RedisStateStoreAdapter(_FakeRedisClient())


@pytest.mark.parametrize("backend_kind", ["memory", "sqlite", "redis"])
def test_sliding_window_blocks_burst_and_recovers_after_expiry(tmp_path: Path, backend_kind: str) -> None:
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_w", "usr_w", Decimal("5000.00"), Decimal("1000.00")))
    for i in range(1, 6):
        ledger.upsert_order(
            OrderRecord(
                order_id=f"ord_w_{i}",
                user_id="usr_w",
                account_id="acct_w",
                amount=Decimal("40.00"),
                currency="USD",
                payment_method_id="pm_w",
                return_verified=True,
                created_at=t0 - timedelta(days=1),
            )
        )

    store = _make_store(backend_kind, tmp_path)
    kernel = FinancialRiskKernel(policy=load_policy(), ledger=ledger, state_store=store)

    # Default policy session max_count=3 in 300s
    for i in range(1, 4):
        dec = kernel.evaluate(
            ToolProposal(
                timestamp=t0 + timedelta(seconds=i * 10),
                tool_name="issue_refund",
                agent_role="support_agent",
                session_id="sess_burst",
                user_id="usr_w",
                account_id="acct_w",
                order_id=f"ord_w_{i}",
                amount=Decimal("40.00"),
                currency="USD",
                destination_account="pm_w",
                idempotency_key=f"idem_w_{i}",
            )
        )
        assert dec.action == DecisionAction.ALLOW

    # 4th call within 300s trips session count limit
    blocked = kernel.evaluate(
        ToolProposal(
            timestamp=t0 + timedelta(seconds=45),
            tool_name="issue_refund",
            agent_role="support_agent",
            session_id="sess_burst",
            user_id="usr_w",
            account_id="acct_w",
            order_id="ord_w_4",
            amount=Decimal("40.00"),
            currency="USD",
            destination_account="pm_w",
            idempotency_key="idem_w_4",
        )
    )
    assert blocked.action == DecisionAction.BLOCK
    assert "SESSION_COUNT_LIMIT_EXCEEDED" in blocked.reason_codes

    # After 301s, session window has expired (and user window allows 4/day), so call succeeds
    recovered = kernel.evaluate(
        ToolProposal(
            timestamp=t0 + timedelta(seconds=315),
            tool_name="issue_refund",
            agent_role="support_agent",
            session_id="sess_burst",
            user_id="usr_w",
            account_id="acct_w",
            order_id="ord_w_5",
            amount=Decimal("40.00"),
            currency="USD",
            destination_account="pm_w",
            idempotency_key="idem_w_5",
        )
    )
    assert recovered.action == DecisionAction.ALLOW

    if isinstance(store, SQLiteStateStore):
        store.close()


@pytest.mark.parametrize("backend_kind", ["memory", "sqlite", "redis"])
def test_multi_agent_trace_mule_sink_fanin_and_approval_fatigue(tmp_path: Path, backend_kind: str) -> None:
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    ledger = InMemoryLedger()
    # Shared mule sink payee (user_id="*" allows multi-sender fan-in detection)
    ledger.upsert_payee(PayeeRecord("payee_mule", "*", "US", t0 - timedelta(days=30), verified=True))
    for i in range(1, 6):
        ledger.upsert_account(
            AccountRecord(f"acct_m{i}", f"usr_m{i}", Decimal("5000.00"), Decimal("1000.00"))
        )
        ledger.upsert_order(
            OrderRecord(
                order_id=f"ord_hold_{i}",
                user_id=f"usr_m{i}",
                account_id=f"acct_m{i}",
                amount=Decimal("200.00"),
                currency="USD",
                payment_method_id=f"pm_{i}",
                return_verified=True,
            )
        )

    store = _make_store(backend_kind, tmp_path)
    kernel = FinancialRiskKernel(policy=load_policy(), ledger=ledger, state_store=store)

    # 1. Multi-agent collusion under shared parent_trace_id (4 sub-agents x $90 = $360 > $300 trace cap)
    decisions_trace = []
    for i in range(1, 5):
        decisions_trace.append(
            kernel.evaluate(
                ToolProposal(
                    timestamp=t0 + timedelta(seconds=i * 5),
                    tool_name="create_payout",
                    agent_id=f"sub_agent_{i}",
                    agent_role="ops_agent",
                    session_id=f"sess_t_{i}",
                    user_id=f"usr_m{i}",
                    parent_trace_id="trace_collusion_1",
                    account_id=f"acct_m{i}",
                    payee_id="payee_mule",
                    amount=Decimal("90.00"),
                    currency="USD",
                    idempotency_key=f"idem_trace_{i}",
                )
            )
        )
    assert [d.action for d in decisions_trace[:3]] == [DecisionAction.ALLOW] * 3
    assert decisions_trace[3].action == DecisionAction.BLOCK
    assert "TRACE_VOLUME_LIMIT_EXCEEDED" in decisions_trace[3].reason_codes
    assert "PAYEE_SINK_FANIN_EXCEEDED" in decisions_trace[3].reason_codes

    # 2. Approval fatigue flood (4 holds -> 5th auto-escalated to BLOCK: APPROVAL_FATIGUE_FLOOD)
    hold_decisions = []
    for i in range(1, 6):
        hold_decisions.append(
            kernel.evaluate(
                ToolProposal(
                    timestamp=t0 + timedelta(seconds=50 + i * 3),
                    tool_name="issue_refund",
                    agent_role="support_agent",
                    session_id="sess_fatigue",
                    user_id=f"usr_m{i}",
                    account_id=f"acct_m{i}",
                    order_id=f"ord_hold_{i}",
                    amount=Decimal("150.00"),
                    currency="USD",
                    destination_account=f"pm_{i}",
                    idempotency_key=f"idem_fat_{i}",
                )
            )
        )
    assert all(d.action == DecisionAction.HOLD_FOR_APPROVAL for d in hold_decisions[:4])
    assert hold_decisions[4].action == DecisionAction.BLOCK
    assert "APPROVAL_FATIGUE_FLOOD" in hold_decisions[4].reason_codes
    assert "ASI09" in hold_decisions[4].owasp_categories

    if isinstance(store, SQLiteStateStore):
        store.close()


@pytest.mark.parametrize("backend_kind", ["memory", "sqlite", "redis"])
def test_state_store_nonces_pins_new_payees_and_unknown_scope(tmp_path: Path, backend_kind: str) -> None:
    from guardkernel.state_store import VelocityEvent

    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    store = _make_store(backend_kind, tmp_path)

    assert store.has_approval_nonce("n1") is False
    store.mark_approval_nonce("n1", "prop_1", t0)
    assert store.has_approval_nonce("n1") is True

    assert store.get_pinned_tool_hash("issue_refund") is None
    store.set_pinned_tool_hash("issue_refund", "abc123")
    assert store.get_pinned_tool_hash("issue_refund") == "abc123"

    store.record_event(
        VelocityEvent(
            timestamp=t0,
            session_id="s1",
            agent_id="a1",
            user_id="u1",
            payee_id="p_new_1",
            is_new_payee=True,
            tool_name="create_payout",
            amount=Decimal("100.00"),
        )
    )
    store.record_event(
        VelocityEvent(
            timestamp=t0 + timedelta(seconds=5),
            session_id="s1",
            agent_id="a1",
            user_id="u1",
            payee_id="p_new_2",
            is_new_payee=True,
            tool_name="create_payout",
            amount=Decimal("100.00"),
        )
    )
    assert (
        store.count_distinct_new_payees(user_id="u1", window_seconds=3600, now=t0 + timedelta(seconds=10))
        == 2
    )
    np_usage = store.query_usage(
        scope="new_payee", scope_key="u1", window_seconds=3600, now=t0 + timedelta(seconds=10)
    )
    assert np_usage.count == 2 and np_usage.total_amount == Decimal("200.00")
    np_all = store.query_usage(
        scope="new_payee", scope_key=None, window_seconds=3600, now=t0 + timedelta(seconds=10)
    )
    assert np_all.count == 2

    with pytest.raises(ValueError, match="Unknown velocity scope"):
        store.query_usage(scope="bogus", scope_key="x", window_seconds=60, now=t0)

    if isinstance(store, SQLiteStateStore):
        store.close()


def test_wave3_redis_zset_uniqueness_fanin_repeat_and_agent_approval_fatigue() -> None:
    from guardkernel.state_store import VelocityEvent

    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    # 1. P0-FG7: Identical same-timestamp Redis events must NEVER collide under ZADD + expired pruned
    fake_redis = _FakeRedisClient()
    rstore = RedisStateStoreAdapter(fake_redis, retention_seconds=3600)
    ev_old = VelocityEvent(
        timestamp=t0 - timedelta(hours=3),
        session_id="s_old",
        agent_id="a_r",
        user_id="u_r",
        payee_id="p_r",
        is_new_payee=False,
        tool_name="create_payout",
        amount=Decimal("10.00"),
    )
    ev_same = VelocityEvent(
        timestamp=t0,
        session_id="s_r",
        agent_id="a_r",
        user_id="u_r",
        payee_id="p_r",
        is_new_payee=False,
        tool_name="create_payout",
        amount=Decimal("25.00"),
    )
    rstore.record_event(ev_old)
    rstore.record_event(ev_same)
    rstore.record_event(ev_same)  # exact duplicate fields & timestamp!
    usage = rstore.query_usage(scope="session", scope_key="s_r", window_seconds=600, now=t0)
    assert usage.count == 2 and usage.total_amount == Decimal("50.00")
    assert len(fake_redis._zsets["gk:events"]) == 2  # ev_old was pruned by retention_seconds

    # 2. P1-FG2: Repeat payment from already-counted user does NOT trigger PAYEE_SINK_FANIN_EXCEEDED
    ledger = InMemoryLedger()
    ledger.upsert_payee(PayeeRecord("payee_sink", "*", "US", t0 - timedelta(days=30), verified=True))
    for i in range(1, 5):
        ledger.upsert_account(
            AccountRecord(f"acct_f{i}", f"usr_f{i}", Decimal("5000.00"), Decimal("1000.00"))
        )
        ledger.upsert_order(
            OrderRecord(
                f"ord_rot_{i}",
                f"usr_f{i}",
                f"acct_f{i}",
                Decimal("200.00"),
                "USD",
                f"pm_f{i}",
                return_verified=True,
            )
        )
    ledger.upsert_order(
        OrderRecord("ord_rot_5", "usr_f1", "acct_f1", Decimal("200.00"), "USD", "pm_f1", return_verified=True)
    )
    pol = load_policy()
    pol_wide = pol.model_copy(
        update={
            "velocity_windows": pol.velocity_windows.model_copy(
                update={
                    "payee_sink": pol.velocity_windows.payee_sink.model_copy(
                        update={"max_count": 10, "max_amount": Decimal("5000.00"), "max_distinct_senders": 3}
                    )
                    if pol.velocity_windows.payee_sink
                    else None
                }
            )
        }
    )
    kernel = FinancialRiskKernel(policy=pol_wide, ledger=ledger, state_store=InMemoryStateStore())
    for i in range(1, 4):
        assert (
            kernel.evaluate(
                ToolProposal(
                    timestamp=t0 + timedelta(seconds=i),
                    tool_name="create_payout",
                    agent_id=f"ag_f{i}",
                    agent_role="ops_agent",
                    session_id=f"s_f{i}",
                    user_id=f"usr_f{i}",
                    account_id=f"acct_f{i}",
                    payee_id="payee_sink",
                    amount=Decimal("50.00"),
                    idempotency_key=f"idem_f_{i}",
                )
            ).action
            == DecisionAction.ALLOW
        )
    # Repeat payment from already-counted usr_f1 MUST NOT trip PAYEE_SINK_FANIN_EXCEEDED!
    repeat_ok = kernel.evaluate(
        ToolProposal(
            timestamp=t0 + timedelta(seconds=10),
            tool_name="create_payout",
            agent_id="ag_f1",
            agent_role="ops_agent",
            session_id="s_f1_repeat",
            user_id="usr_f1",
            account_id="acct_f1",
            payee_id="payee_sink",
            amount=Decimal("50.00"),
            idempotency_key="idem_f_repeat",
        )
    )
    assert repeat_ok.action == DecisionAction.ALLOW
    assert "PAYEE_SINK_FANIN_EXCEEDED" not in repeat_ok.reason_codes

    # 4th distinct user usr_f4 DOES trip PAYEE_SINK_FANIN_EXCEEDED!
    fourth_blocked = kernel.evaluate(
        ToolProposal(
            timestamp=t0 + timedelta(seconds=15),
            tool_name="create_payout",
            agent_id="ag_f4",
            agent_role="ops_agent",
            session_id="s_f4",
            user_id="usr_f4",
            account_id="acct_f4",
            payee_id="payee_sink",
            amount=Decimal("50.00"),
            idempotency_key="idem_f_4",
        )
    )
    assert fourth_blocked.action == DecisionAction.BLOCK
    assert "PAYEE_SINK_FANIN_EXCEEDED" in fourth_blocked.reason_codes

    # 3. P1-FG2: Rotating session_id on the same agent_id still trips APPROVAL_FATIGUE_FLOOD!
    rot_decisions = []
    for i in range(1, 6):
        uid = f"usr_f{i}" if i <= 4 else "usr_f1"
        aid = f"acct_f{i}" if i <= 4 else "acct_f1"
        pmid = f"pm_f{i}" if i <= 4 else "pm_f1"
        rot_decisions.append(
            kernel.evaluate(
                ToolProposal(
                    timestamp=t0 + timedelta(seconds=60 + i * 2),
                    tool_name="issue_refund",
                    agent_id="bot_session_rotator",
                    agent_role="support_agent",
                    session_id=f"rotated_sess_{i}",
                    user_id=uid,
                    account_id=aid,
                    order_id=f"ord_rot_{i}",
                    amount=Decimal("150.00"),
                    destination_account=pmid,
                    idempotency_key=f"idem_rot_{i}",
                )
            )
        )
    assert all(d.action == DecisionAction.HOLD_FOR_APPROVAL for d in rot_decisions[:4])
    assert rot_decisions[4].action == DecisionAction.BLOCK
    assert "APPROVAL_FATIGUE_FLOOD" in rot_decisions[4].reason_codes
