# Cryptographic Dual Control & Agentic Payment Mandates

## Dual-Control Approval Resume (`HOLD_FOR_APPROVAL -> ALLOW`)

When a legitimate high-value call exceeds `auto_allow_max`, `FinancialRiskKernel` returns `HOLD_FOR_APPROVAL` with a deterministic `approval_challenge_hash` bound to the immutable economic fields (`tool_name`, `tenant_id`, `user_id`, `agent_id`, `account_id`, `order_id`, `payee_id`, `amount`, `currency`, `destination_account`, `destination_corridor`).

A human risk officer signs a single-use token (HMAC-SHA256 via stdlib, or Ed25519 via `guardkernel[crypto]`):

```python
from guardkernel import ApprovalTokenIssuer, ApprovalTokenVerifier, FinancialRiskKernel

issuer = ApprovalTokenIssuer(hmac_secret=SECRET)
verifier = ApprovalTokenVerifier(hmac_secret=SECRET, allowed_approver_roles={"risk_officer", "cfo"})
kernel = FinancialRiskKernel(policy=policy, ledger=ledger, approval_verifier=verifier)

token = issuer.issue_for_proposal(held_proposal, policy_hash=kernel.policy_hash, approver_id="sara")
resumed = kernel.evaluate(held_proposal.model_copy(update={"approval_token": token}))
```

- **M-of-N Quorum:** Transactions above `dual_control.high_value_threshold` require multiple distinct approver tokens joined via `ApprovalTokenIssuer.combine_tokens([t1, t2])`. Duplicate approvers are rejected (`APPROVAL_DUPLICATE_APPROVER`).
- **Anti-Tamper & Anti-Replay:** Mutating amount, payee, or policy hash fails (`APPROVAL_BINDING_MISMATCH` / `APPROVAL_POLICY_MISMATCH`). Reusing a consumed nonce fails (`APPROVAL_TOKEN_REPLAY`).
- **No Double-Counted Velocity:** Held requests count toward `approval_holds` (stopping `APPROVAL_FATIGUE_FLOOD`) without consuming monetary execution caps before release.

## Agentic Commerce Mandates (AP2 / Visa TAP / Mastercard Agent Pay / Stripe SPT)

Attach a signed `MandateContext` to `ToolProposal.mandate` and configure `FinancialRiskKernel(..., mandate_verifier=MandateVerifier(hmac_secret=...))` (or `ed25519_public_key=...`). `MandateVerifier` fails closed without a verification key, validates issuer trust, cryptographic signature, `issued_at`/`expires_at` bounds, single-use `mandate.nonce` replay burn, agent/user binding, allowed tools, allowed payees (checked against both `payee_id` and `destination_account`), corridors, currency, and maximum monetary ceiling.
