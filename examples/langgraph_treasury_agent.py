"""Runnable example: LangGraph treasury workflow with LangGraphGuardNode HITL interrupt & resume."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from guardkernel import (
    ApprovalTokenIssuer,
    ApprovalTokenVerifier,
    FinancialRiskKernel,
    InMemoryLedger,
    load_policy,
)
from guardkernel.adapters import LangGraphGuardNode
from guardkernel.ledger import AccountRecord, OrderRecord


def main() -> None:
    now = datetime.now(UTC)
    secret = "langgraph-hitl-secret"
    issuer = ApprovalTokenIssuer(hmac_secret=secret)
    verifier = ApprovalTokenVerifier(hmac_secret=secret)

    ledger = InMemoryLedger()
    ledger.upsert_account(AccountRecord("acct_lg", "usr_corp", Decimal("10000.00"), Decimal("2000.00")))
    ledger.upsert_order(
        OrderRecord(
            order_id="ord_lg_180",
            user_id="usr_corp",
            account_id="acct_lg",
            amount=Decimal("180.00"),
            currency="USD",
            payment_method_id="pm_corp_1",
            return_verified=True,
            created_at=now - timedelta(days=1),
        )
    )

    policy = load_policy()
    kernel = FinancialRiskKernel(policy=policy, ledger=ledger, approval_verifier=verifier)
    guard_node = LangGraphGuardNode(kernel)

    # Step 1: Agent proposes a $180 refund (> $100 auto-cap) -> routes to human_approval
    state: dict[str, Any] = {
        "thread_id": "thread_treasury_42",
        "pending_tool_call": {
            "name": "issue_refund",
            "arguments": {
                "order_id": "ord_lg_180",
                "account_id": "acct_lg",
                "user_id": "usr_corp",
                "destination_account": "pm_corp_1",
                "amount": "180.00",
                "currency": "USD",
                "idempotency_key": "lg_idem_1",
                "reason": "Verified damaged hardware return",
            },
        },
        "guard_context": {"agent_role": "support_agent"},
    }
    held_update = guard_node(state)
    print("Route 1:", guard_node.route(held_update), "| HITL payload:", held_update["hitl_interrupt"])

    # Step 2: Human reviewer signs the approval_challenge_hash and resumes graph state
    interrupt_payload = held_update["hitl_interrupt"]
    token = issuer.issue(
        proposal_binding_hash=interrupt_payload["approval_challenge_hash"],
        policy_hash=interrupt_payload["policy_hash"],
        approver_id="treasury_lead_maya",
        max_approved_amount=Decimal("180.00"),
        currency="USD",
    )
    resumed_update = guard_node({**state, "approval_token": token})
    print(
        "Route 2:", guard_node.route(resumed_update), "| Approved args:", resumed_update["approved_arguments"]
    )


if __name__ == "__main__":
    main()
