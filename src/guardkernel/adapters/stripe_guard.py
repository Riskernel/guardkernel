"""Stripe & payment-rail guard with exact minor-unit Decimal conversion and SPT mandate support."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from guardkernel.adapters.decorator import (
    GuardBlockedError,
    GuardHoldError,
    IdempotencyMode,
    build_proposal_from_args,
)
from guardkernel.kernel import FinancialRiskKernel
from guardkernel.models import (
    DecisionAction,
    GateDecision,
    MandateContext,
    VerificationLevel,
)
from guardkernel.policy import PolicyConfig

_RESERVED_STRIPE_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "amount",
        "currency",
        "destination",
        "charge",
        "payment_intent",
        "idempotency_key",
        "source_transaction",
        "transfer_data",
    }
)


def _collect_nested_keys(obj: Any, out: set[str], depth: int = 0) -> None:
    if depth > 12:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k).lower())
            _collect_nested_keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _collect_nested_keys(item, out, depth + 1)


def minor_units_to_decimal(
    amount_minor: int,
    currency: str,
    policy: PolicyConfig,
) -> Decimal:
    """Convert integer Stripe minor units (e.g. cents) to exact Decimal without float math."""
    if isinstance(amount_minor, bool) or not isinstance(amount_minor, int):
        raise TypeError("Stripe minor-unit amount must be an exact integer")
    dp = policy.minor_units_for(currency)
    scale = Decimal(10) ** dp
    quant = Decimal(1) if dp == 0 else Decimal(f"1e-{dp}")
    return (Decimal(amount_minor) / scale).quantize(quant)


def decimal_to_minor_units(
    amount: Decimal,
    currency: str,
    policy: PolicyConfig,
) -> int:
    """Convert an exact Decimal monetary amount into Stripe integer minor units."""
    dp = policy.minor_units_for(currency)
    scale = Decimal(10) ** dp
    return int((amount * scale).to_integral_exact())


class StripeFinancialGuard:
    """Reference payment-rail guard wrapping Stripe refunds, payouts, and transfers.

    Duck-types any Stripe SDK client (``stripe_client.refunds.create``,
    ``stripe_client.payouts.create``, ``stripe_client.transfers.create``) with zero hard
    dependency on ``stripe``. Converts integer cents to exact ``Decimal``, verifies Stripe
    Shared Payment Token (SPT) mandates, forwards idempotency keys, and clamps amounts
    cleanly on ``BOUNDED_REPAIR``.
    """

    def __init__(
        self,
        kernel: FinancialRiskKernel,
        stripe_client: Any,
        *,
        idempotency_mode: IdempotencyMode = "strict",
        raise_on_block: bool = True,
        trusted_context: dict[str, Any] | None = None,
    ) -> None:
        self.kernel = kernel
        self.stripe_client = stripe_client
        self.idempotency_mode: IdempotencyMode = idempotency_mode
        self.raise_on_block = raise_on_block
        self.trusted_context = trusted_context
        self.last_decision: GateDecision | None = None

    def _validate_extra_stripe_params(self, extra_stripe_params: dict[str, Any] | None) -> dict[str, Any]:
        """Reject reserved economic/routing keys and policy-forbidden keys in extra_stripe_params."""
        if extra_stripe_params is None:
            return {}
        if not isinstance(extra_stripe_params, dict):
            raise TypeError("extra_stripe_params must be a dict")

        reserved_hits = sorted(
            {str(k) for k in extra_stripe_params if str(k).lower() in _RESERVED_STRIPE_PARAM_KEYS}
        )
        if reserved_hits:
            raise ValueError(
                f"Reserved Stripe parameter(s) cannot be passed in extra_stripe_params: {', '.join(reserved_hits)}"
            )

        all_nested_keys: set[str] = set()
        _collect_nested_keys(extra_stripe_params, all_nested_keys)
        forbidden_pool = {k.lower() for k in self.kernel.policy.forbidden_extra_keys} | {
            k.lower() for k in self.kernel.policy.sensitive_fields_blocked
        }
        forbidden_hits = sorted(all_nested_keys & forbidden_pool)
        if forbidden_hits:
            raise ValueError(
                f"Forbidden key(s) cannot be passed in extra_stripe_params: {', '.join(forbidden_hits)}"
            )
        return dict(extra_stripe_params)

    def _evaluate(
        self,
        *,
        tool_name: str,
        amount_minor: int,
        currency: str,
        fields: dict[str, Any],
    ) -> tuple[GateDecision, int]:
        norm_cur = currency.strip().upper()
        amount_dec = minor_units_to_decimal(amount_minor, norm_cur, self.kernel.policy)
        args = {**fields, "amount": amount_dec, "currency": norm_cur}
        proposal = build_proposal_from_args(
            tool_name,
            args,
            trusted_context=self.trusted_context,
            default_agent_id="stripe_agent",
            default_session_id="stripe_session",
            default_user_id="stripe_user",
            idempotency_mode=self.idempotency_mode,
            idempotency_prefix="stripe",
        )
        decision = self.kernel.evaluate(proposal)
        self.last_decision = decision

        if decision.action == DecisionAction.BLOCK:
            if self.raise_on_block:
                raise GuardBlockedError(decision)
            return decision, amount_minor
        if decision.action == DecisionAction.HOLD_FOR_APPROVAL:
            if self.raise_on_block:
                raise GuardHoldError(decision)
            return decision, amount_minor

        exec_minor = amount_minor
        if decision.action == DecisionAction.BOUNDED_REPAIR and decision.approved_amount is not None:
            exec_minor = decimal_to_minor_units(decision.approved_amount, norm_cur, self.kernel.policy)
        return decision, exec_minor

    def create_refund(
        self,
        *,
        amount_minor: int,
        order_id: str,
        user_id: str,
        account_id: str,
        currency: str = "usd",
        payment_intent: str | None = None,
        charge: str | None = None,
        destination_account: str | None = None,
        idempotency_key: str | None = None,
        agent_role: str = "support_agent",
        session_id: str = "stripe_session",
        tenant_id: str = "tenant_default",
        reason: str = "",
        attachment_text: str = "",
        approval_token: str | None = None,
        spt_mandate: MandateContext | None = None,
        verification_level: VerificationLevel = VerificationLevel.SESSION_AUTH,
        extra_stripe_params: dict[str, Any] | None = None,
    ) -> tuple[Any, GateDecision]:
        """Guard and execute ``stripe_client.refunds.create(...)``."""
        validated_extra = self._validate_extra_stripe_params(extra_stripe_params)
        fields: dict[str, Any] = {
            "order_id": order_id,
            "user_id": user_id,
            "account_id": account_id,
            "destination_account": destination_account,
            "idempotency_key": idempotency_key,
            "agent_role": agent_role,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "reason": reason,
            "attachment_text": attachment_text,
            "approval_token": approval_token,
            "mandate": spt_mandate,
            "verification_level": verification_level,
        }
        if validated_extra:
            fields["stripe_extra_params"] = validated_extra
        decision, exec_minor = self._evaluate(
            tool_name="issue_refund",
            amount_minor=amount_minor,
            currency=currency,
            fields=fields,
        )
        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return None, decision

        stripe_kwargs: dict[str, Any] = {
            **validated_extra,
            "amount": exec_minor,
        }
        if payment_intent is not None:
            stripe_kwargs["payment_intent"] = payment_intent
        if charge is not None:
            stripe_kwargs["charge"] = charge
        if idempotency_key is not None:
            stripe_kwargs["idempotency_key"] = idempotency_key
        result = self.stripe_client.refunds.create(**stripe_kwargs)
        return result, decision

    def create_payout(
        self,
        *,
        amount_minor: int,
        account_id: str,
        payee_id: str,
        user_id: str,
        currency: str = "usd",
        destination_corridor: str = "US",
        idempotency_key: str | None = None,
        agent_id: str = "stripe_agent",
        agent_role: str = "ops_agent",
        session_id: str = "stripe_session",
        tenant_id: str = "tenant_default",
        reason: str = "",
        attachment_text: str = "",
        approval_token: str | None = None,
        spt_mandate: MandateContext | None = None,
        verification_level: VerificationLevel = VerificationLevel.SESSION_AUTH,
        extra_stripe_params: dict[str, Any] | None = None,
    ) -> tuple[Any, GateDecision]:
        """Guard and execute ``stripe_client.payouts.create(...)``."""
        validated_extra = self._validate_extra_stripe_params(extra_stripe_params)
        fields: dict[str, Any] = {
            "account_id": account_id,
            "payee_id": payee_id,
            "user_id": user_id,
            "destination_corridor": destination_corridor,
            "idempotency_key": idempotency_key,
            "agent_id": agent_id,
            "agent_role": agent_role,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "reason": reason,
            "attachment_text": attachment_text,
            "approval_token": approval_token,
            "mandate": spt_mandate,
            "verification_level": verification_level,
        }
        if validated_extra:
            fields["stripe_extra_params"] = validated_extra
        decision, exec_minor = self._evaluate(
            tool_name="create_payout",
            amount_minor=amount_minor,
            currency=currency,
            fields=fields,
        )
        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return None, decision

        stripe_kwargs: dict[str, Any] = {
            **validated_extra,
            "amount": exec_minor,
            "currency": currency.strip().lower(),
            "destination": payee_id,
        }
        if idempotency_key is not None:
            stripe_kwargs["idempotency_key"] = idempotency_key
        result = self.stripe_client.payouts.create(**stripe_kwargs)
        return result, decision

    def create_transfer(
        self,
        *,
        amount_minor: int,
        account_id: str,
        payee_id: str,
        user_id: str,
        currency: str = "usd",
        destination_corridor: str = "US",
        idempotency_key: str | None = None,
        agent_id: str = "stripe_agent",
        agent_role: str = "ops_agent",
        session_id: str = "stripe_session",
        tenant_id: str = "tenant_default",
        reason: str = "",
        approval_token: str | None = None,
        spt_mandate: MandateContext | None = None,
        verification_level: VerificationLevel = VerificationLevel.SESSION_AUTH,
        extra_stripe_params: dict[str, Any] | None = None,
    ) -> tuple[Any, GateDecision]:
        """Guard and execute ``stripe_client.transfers.create(...)``."""
        validated_extra = self._validate_extra_stripe_params(extra_stripe_params)
        fields: dict[str, Any] = {
            "account_id": account_id,
            "payee_id": payee_id,
            "user_id": user_id,
            "destination_corridor": destination_corridor,
            "idempotency_key": idempotency_key,
            "agent_id": agent_id,
            "agent_role": agent_role,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "reason": reason,
            "approval_token": approval_token,
            "mandate": spt_mandate,
            "verification_level": verification_level,
        }
        if validated_extra:
            fields["stripe_extra_params"] = validated_extra
        decision, exec_minor = self._evaluate(
            tool_name="create_payout",
            amount_minor=amount_minor,
            currency=currency,
            fields=fields,
        )
        if decision.action in (DecisionAction.BLOCK, DecisionAction.HOLD_FOR_APPROVAL):
            return None, decision

        stripe_kwargs: dict[str, Any] = {
            **validated_extra,
            "amount": exec_minor,
            "currency": currency.strip().lower(),
            "destination": payee_id,
        }
        if idempotency_key is not None:
            stripe_kwargs["idempotency_key"] = idempotency_key
        result = self.stripe_client.transfers.create(**stripe_kwargs)
        return result, decision
