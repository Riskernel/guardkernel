"""Cryptographic dual-control approval tokens (HMAC-SHA256 + optional Ed25519) & AP2/TAP/SPT mandates."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from guardkernel.models import MandateContext, ToolProposal, to_decimal, utc_now


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(token: str) -> bytes:
    pad = "=" * (-len(token) % 4)
    return base64.urlsafe_b64decode(token + pad)


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_proposal_binding_hash(proposal: ToolProposal) -> str:
    """Compute canonical SHA-256 binding hash over immutable economic fields of a ToolProposal.

    Excludes ephemeral transport fields (proposal_id, timestamp, approval_token) so a human
    can inspect and sign a held transaction and the agent can re-submit with the signed token
    without altering amount, currency, tool, account, order, payee, destination, or corridor.
    """
    material = {
        "tool_name": proposal.tool_name,
        "tenant_id": proposal.tenant_id,
        "user_id": proposal.user_id,
        "agent_id": proposal.agent_id,
        "agent_role": proposal.agent_role,
        "account_id": proposal.account_id,
        "order_id": proposal.order_id,
        "payee_id": proposal.payee_id,
        "amount": str(to_decimal(proposal.amount)),
        "currency": proposal.currency.upper(),
        "destination_account": proposal.destination_account,
        "destination_corridor": proposal.destination_corridor.strip().upper(),
    }
    return hashlib.sha256(_canonical_bytes(material)).hexdigest()


@dataclass(frozen=True)
class ApprovalVerificationResult:
    """Outcome of verifying a single or M-of-N dual-control approval token."""

    valid: bool
    reason_codes: list[str] = field(default_factory=list)
    approvers: list[str] = field(default_factory=list)
    nonces: list[str] = field(default_factory=list)
    max_approved_amount: Decimal | None = None


class ApprovalTokenIssuer:
    """Signs cryptographic human-approval tokens bound to proposal_binding_hash and policy_hash.

    Supports zero-dependency HMAC-SHA256 by default and optional Ed25519 asymmetric signing
    when ``cryptography`` is installed (``pip install "guardkernel[crypto]"``).
    """

    def __init__(
        self,
        *,
        hmac_secret: str | bytes | None = None,
        ed25519_private_key: Any | None = None,
    ) -> None:
        if hmac_secret is None and ed25519_private_key is None:
            raise ValueError("Provide either hmac_secret or ed25519_private_key")
        self._hmac_key = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else hmac_secret
        self._ed25519_private = ed25519_private_key

    def issue(
        self,
        *,
        proposal_binding_hash: str,
        policy_hash: str,
        approver_id: str,
        approver_role: str = "risk_officer",
        max_approved_amount: Decimal | str,
        currency: str = "USD",
        ttl_seconds: int = 900,
        issued_at: datetime | None = None,
        nonce: str | None = None,
    ) -> str:
        """Issue one signed approval token string (``gkap1.<payload_b64>.<sig_b64>``)."""
        now = (issued_at or utc_now()).astimezone(UTC)
        exp = now + timedelta(seconds=ttl_seconds)
        alg = "ED25519" if self._ed25519_private is not None else "HMAC-SHA256"
        payload = {
            "v": 1,
            "alg": alg,
            "proposal_binding_hash": proposal_binding_hash,
            "policy_hash": policy_hash,
            "approver_id": approver_id,
            "approver_role": approver_role,
            "max_approved_amount": str(to_decimal(max_approved_amount)),
            "currency": currency.strip().upper(),
            "issued_at": now.isoformat(),
            "expires_at": exp.isoformat(),
            "nonce": nonce or f"apn_{secrets.token_hex(12)}",
        }
        payload_bytes = _canonical_bytes(payload)
        if self._ed25519_private is not None:
            sig_bytes = bytes(self._ed25519_private.sign(payload_bytes))
        else:
            assert self._hmac_key is not None
            sig_bytes = hmac.new(self._hmac_key, payload_bytes, hashlib.sha256).digest()
        return f"gkap1.{_b64url_encode(payload_bytes)}.{_b64url_encode(sig_bytes)}"

    def issue_for_proposal(
        self,
        proposal: ToolProposal,
        *,
        policy_hash: str,
        approver_id: str,
        approver_role: str = "risk_officer",
        ttl_seconds: int = 900,
        issued_at: datetime | None = None,
        nonce: str | None = None,
    ) -> str:
        """Convenience helper to sign an approval directly for a ToolProposal."""
        return self.issue(
            proposal_binding_hash=compute_proposal_binding_hash(proposal),
            policy_hash=policy_hash,
            approver_id=approver_id,
            approver_role=approver_role,
            max_approved_amount=proposal.amount,
            currency=proposal.currency,
            ttl_seconds=ttl_seconds,
            issued_at=issued_at or proposal.timestamp,
            nonce=nonce,
        )

    @staticmethod
    def combine_tokens(tokens: list[str]) -> str:
        """Combine multiple distinct approver tokens for M-of-N dual control."""
        return ";".join(t.strip() for t in tokens if t.strip())


class ApprovalTokenVerifier:
    """Verifies single or M-of-N dual-control tokens with constant-time signature checks."""

    def __init__(
        self,
        *,
        hmac_secret: str | bytes | None = None,
        ed25519_public_key: Any | None = None,
        allowed_approver_roles: set[str] | None = None,
    ) -> None:
        if hmac_secret is None and ed25519_public_key is None:
            raise ValueError("Provide either hmac_secret or ed25519_public_key")
        self._hmac_key = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else hmac_secret
        self._ed25519_public = ed25519_public_key
        self._allowed_roles = allowed_approver_roles

    def _verify_signature(self, alg: str, payload_bytes: bytes, sig_bytes: bytes) -> bool:
        if alg == "HMAC-SHA256":
            if self._hmac_key is None:
                return False
            expected = hmac.new(self._hmac_key, payload_bytes, hashlib.sha256).digest()
            return hmac.compare_digest(expected, sig_bytes)
        if alg == "ED25519":
            if self._ed25519_public is None:
                return False
            try:
                self._ed25519_public.verify(sig_bytes, payload_bytes)
            except Exception:  # noqa: BLE001 - cryptography InvalidSignature inherits directly from Exception
                return False
            return True
        return False

    def verify(
        self,
        token_bundle: str,
        *,
        proposal: ToolProposal,
        policy_hash: str,
        required_approvals: int = 1,
        now: datetime | None = None,
        is_nonce_used: Any | None = None,
    ) -> ApprovalVerificationResult:
        """Verify one or more semicolon-delimited approval tokens against proposal and policy."""
        tokens = [part.strip() for part in token_bundle.split(";") if part.strip()]
        if not tokens:
            return ApprovalVerificationResult(valid=False, reason_codes=["APPROVAL_TOKEN_INVALID"])

        expected_binding = compute_proposal_binding_hash(proposal)
        check_now = (now or proposal.timestamp).astimezone(UTC)
        approvers: list[str] = []
        nonces: list[str] = []
        reasons: list[str] = []
        min_approved_amt: Decimal | None = None

        for raw_tok in tokens:
            parts = raw_tok.split(".")
            if len(parts) != 3 or parts[0] != "gkap1":
                reasons.append("APPROVAL_TOKEN_INVALID")
                continue
            try:
                payload_bytes = _b64url_decode(parts[1])
                sig_bytes = _b64url_decode(parts[2])
                payload = json.loads(payload_bytes.decode("utf-8"))
            except (ValueError, TypeError, UnicodeDecodeError):
                reasons.append("APPROVAL_TOKEN_INVALID")
                continue

            if not isinstance(payload, dict):
                reasons.append("APPROVAL_TOKEN_INVALID")
                continue

            alg = str(payload.get("alg", "")).upper()
            if not self._verify_signature(alg, payload_bytes, sig_bytes):
                reasons.append("APPROVAL_TOKEN_INVALID")
                continue

            if payload.get("proposal_binding_hash") != expected_binding:
                reasons.append("APPROVAL_BINDING_MISMATCH")
                continue

            if payload.get("policy_hash") != policy_hash:
                reasons.append("APPROVAL_POLICY_MISMATCH")
                continue

            try:
                expires_at = datetime.fromisoformat(str(payload["expires_at"])).astimezone(UTC)
                issued_at = datetime.fromisoformat(str(payload["issued_at"])).astimezone(UTC)
                max_amt = to_decimal(payload["max_approved_amount"])
            except (KeyError, ValueError, TypeError):
                reasons.append("APPROVAL_TOKEN_INVALID")
                continue

            if check_now > expires_at or check_now < issued_at - timedelta(seconds=5):
                reasons.append("APPROVAL_TOKEN_EXPIRED")
                continue

            if str(payload.get("currency", "")).upper() != proposal.currency.upper():
                reasons.append("APPROVAL_BINDING_MISMATCH")
                continue

            if proposal.amount > max_amt:
                reasons.append("APPROVAL_AMOUNT_EXCEEDED")
                continue

            role = str(payload.get("approver_role", ""))
            if self._allowed_roles is not None and role not in self._allowed_roles:
                reasons.append("APPROVAL_ROLE_UNAUTHORIZED")
                continue

            nonce = str(payload.get("nonce", ""))
            if not nonce:
                reasons.append("APPROVAL_TOKEN_INVALID")
                continue
            if is_nonce_used is not None and bool(is_nonce_used(nonce)):
                reasons.append("APPROVAL_TOKEN_REPLAY")
                continue

            approver_id = str(payload.get("approver_id", "")).strip()
            if not approver_id:
                reasons.append("APPROVAL_TOKEN_INVALID")
                continue
            if approver_id in approvers:
                reasons.append("APPROVAL_DUPLICATE_APPROVER")
                continue

            approvers.append(approver_id)
            nonces.append(nonce)
            min_approved_amt = max_amt if min_approved_amt is None else min(min_approved_amt, max_amt)

        if reasons:
            dedup = list(dict.fromkeys(reasons))
            return ApprovalVerificationResult(valid=False, reason_codes=dedup)

        if len(approvers) < required_approvals:
            return ApprovalVerificationResult(
                valid=False,
                reason_codes=["APPROVAL_QUORUM_NOT_MET"],
                approvers=approvers,
            )

        return ApprovalVerificationResult(
            valid=True,
            reason_codes=[],
            approvers=approvers,
            nonces=nonces,
            max_approved_amount=min_approved_amt,
        )


def _mandate_signing_payload(mandate: MandateContext) -> bytes:
    payload = {
        "mandate_id": mandate.mandate_id,
        "protocol": mandate.protocol.value,
        "issuer": mandate.issuer,
        "subject_agent_id": mandate.subject_agent_id,
        "user_id": mandate.user_id,
        "max_amount": str(to_decimal(mandate.max_amount)),
        "currency": mandate.currency.upper(),
        "allowed_tools": list(mandate.allowed_tools),
        "allowed_payees": list(mandate.allowed_payees),
        "allowed_corridors": [c.upper() for c in mandate.allowed_corridors],
        "issued_at": mandate.issued_at.astimezone(UTC).isoformat(),
        "expires_at": mandate.expires_at.astimezone(UTC).isoformat(),
        "nonce": mandate.nonce,
        "algorithm": mandate.algorithm.upper(),
    }
    return _canonical_bytes(payload)


def sign_mandate(
    mandate: MandateContext,
    *,
    hmac_secret: str | bytes | None = None,
    ed25519_private_key: Any | None = None,
) -> MandateContext:
    """Return a copy of ``mandate`` with a valid cryptographic signature."""
    if ed25519_private_key is not None:
        prepared = mandate.model_copy(update={"algorithm": "ED25519"})
        payload_bytes = _mandate_signing_payload(prepared)
        sig = _b64url_encode(bytes(ed25519_private_key.sign(payload_bytes)))
        return prepared.model_copy(update={"signature": sig})
    if hmac_secret is None:
        raise ValueError("Provide either hmac_secret or ed25519_private_key")
    prepared = mandate.model_copy(update={"algorithm": "HMAC-SHA256"})
    payload_bytes = _mandate_signing_payload(prepared)
    key = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else hmac_secret
    sig = _b64url_encode(hmac.new(key, payload_bytes, hashlib.sha256).digest())
    return prepared.model_copy(update={"signature": sig})


@dataclass(frozen=True)
class MandateVerificationResult:
    """Outcome of verifying an agentic commerce payment mandate (AP2 / TAP / SPT)."""

    valid: bool
    reason_codes: list[str] = field(default_factory=list)


class MandateVerifier:
    """Fail-closed verifier for AP2 / Visa TAP / Mastercard Agent Pay / Stripe SPT signed mandates."""

    def __init__(
        self,
        *,
        hmac_secret: str | bytes | None = None,
        ed25519_public_key: Any | None = None,
        trusted_issuers: set[str] | None = None,
    ) -> None:
        if hmac_secret is None and ed25519_public_key is None:
            raise ValueError("Provide either hmac_secret or ed25519_public_key")
        self._hmac_key = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else hmac_secret
        self._ed25519_public = ed25519_public_key
        self._trusted_issuers = trusted_issuers

    def verify(
        self,
        mandate: MandateContext,
        proposal: ToolProposal,
        *,
        now: datetime | None = None,
        is_nonce_used: Any | None = None,
    ) -> MandateVerificationResult:
        """Verify cryptographic signature, validity window, nonce replay, agent binding, scope, and cap."""
        reasons: list[str] = []
        check_now = (now or proposal.timestamp).astimezone(UTC)

        if self._trusted_issuers is not None and mandate.issuer not in self._trusted_issuers:
            reasons.append("MANDATE_UNTRUSTED_ISSUER")

        # Mandatory fail-closed cryptographic signature verification
        payload_bytes = _mandate_signing_payload(mandate)
        sig_ok = False
        try:
            sig_bytes = _b64url_decode(mandate.signature)
        except (ValueError, TypeError):
            sig_bytes = b""
        if mandate.algorithm == "HMAC-SHA256" and self._hmac_key is not None and sig_bytes:
            expected = hmac.new(self._hmac_key, payload_bytes, hashlib.sha256).digest()
            sig_ok = hmac.compare_digest(expected, sig_bytes)
        elif mandate.algorithm == "ED25519" and self._ed25519_public is not None and sig_bytes:
            try:
                self._ed25519_public.verify(sig_bytes, payload_bytes)
                sig_ok = True
            except Exception:  # noqa: BLE001 - cryptography InvalidSignature inherits directly from Exception
                sig_ok = False
        if not sig_ok:
            reasons.append("MANDATE_SIGNATURE_INVALID")

        issued_utc = mandate.issued_at.astimezone(UTC)
        expires_utc = mandate.expires_at.astimezone(UTC)
        if issued_utc > expires_utc or check_now < issued_utc - timedelta(seconds=5):
            reasons.append("MANDATE_NOT_YET_VALID")
        if check_now > expires_utc:
            reasons.append("MANDATE_EXPIRED")

        nonce = mandate.nonce.strip()
        if not nonce:
            reasons.append("MANDATE_NONCE_INVALID")
        elif is_nonce_used is not None and bool(is_nonce_used(nonce)):
            reasons.append("MANDATE_NONCE_REPLAY")

        if mandate.subject_agent_id != proposal.agent_id:
            reasons.append("MANDATE_AGENT_MISMATCH")

        if mandate.user_id is not None and mandate.user_id != proposal.user_id:
            reasons.append("MANDATE_USER_MISMATCH")

        if mandate.allowed_tools and proposal.tool_name not in mandate.allowed_tools:
            reasons.append("MANDATE_SCOPE_EXCEEDED")

        if mandate.allowed_payees:
            targets = [t for t in (proposal.payee_id, proposal.destination_account) if t is not None]
            if not targets or any(t not in mandate.allowed_payees for t in targets):
                reasons.append("MANDATE_PAYEE_NOT_ALLOWED")

        if mandate.allowed_corridors:
            allowed_corr = {c.upper() for c in mandate.allowed_corridors}
            if proposal.destination_corridor.strip().upper() not in allowed_corr:
                reasons.append("MANDATE_SCOPE_EXCEEDED")

        if mandate.currency.upper() != proposal.currency.upper():
            reasons.append("MANDATE_CURRENCY_MISMATCH")

        if proposal.amount > mandate.max_amount:
            reasons.append("MANDATE_AMOUNT_EXCEEDED")

        dedup = list(dict.fromkeys(reasons))
        return MandateVerificationResult(valid=len(dedup) == 0, reason_codes=dedup)
