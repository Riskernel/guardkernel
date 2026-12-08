# Security Policy

## Supported Versions

Security fixes are released on the latest minor version of `guardkernel`.

## Reporting a Vulnerability

Please do not open a public GitHub issue for a security vulnerability. Use GitHub's private vulnerability reporting ("Report a vulnerability" under the repository Security tab) or email `amir@riskernel.com`.

Include the package version, a minimal reproduction, and the security impact. Expect acknowledgement within 5 business days and a fix or written assessment within 30 days.

## Scope

In scope:
- Bypass of any deterministic validator in `guardkernel.validators`, `FinancialRiskKernel`, `ApprovalTokenVerifier`, `MandateVerifier`, or `MCPFinancialGuardMiddleware` / `MCPStdioGuardProxy`.
- Cryptographic flaws in SHA-256 audit chaining (`audit.py`) or HMAC/Ed25519 dual-control token verification (`approvals.py`).
- HTML/script injection in `redteam/html_report.py` or secret/PII leakage into `AuditLogger` JSONL logs.
- Supply-chain or workflow security issues under `.github/workflows/`.

## Project Security Controls

- All GitHub Actions workflows pin third-party actions to full 40-character commit SHAs and declare minimal read-only permissions by default.
- Every push and PR runs `gitleaks`, `CodeQL` (Python + Actions), `pip-audit`, `ruff`, `pyright`, and `tests/test_invariants.py` (enforcing zero `pickle`, `eval`, `exec`, or unsafe `yaml.load`).
- Production dual-control keys and API keys are never persisted in audit logs (`AuditLogger` redacts secret keys before SHA-256 hashing).
- Releases publish to PyPI exclusively via OIDC Trusted Publishing (`release.yml`).
