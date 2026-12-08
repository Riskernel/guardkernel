# Compliance, Audit Replay & SAR Evidence

Every `FinancialRiskKernel.evaluate()` call writes a tamper-evident SHA-256 hash-chained record linking `seq`, `timestamp`, `proposal_hash`, `policy_hash`, `proposal`, `decision`, `prev_hash`, and `record_hash`.

## Secret & PII Redaction

`AuditLogger(path, redact_secrets=True)` recursively redacts sensitive keys (`api_key`, `password`, `secret`, `cvv`, `card_number`, `full_card_number`, `pin`, `private_key`, `ssn`, `authorization`) inside `raw_arguments` and `metadata` prior to hashing so audit files remain safe to archive and share with examiners.

## Regulatory Control Mapping

70+ deterministic kernel reason codes map directly in `guardkernel.compliance.REASON_CODE_REGISTRY` to:

- **OWASP Top 10 for Agentic Applications:** `ASI01` through `ASI10`
- **SOC 2 Trust Services Criteria:** `CC6.1`, `CC6.3`, `CC6.6`, `CC6.7`, `CC7.2`, `CC8.1`
- **PCI-DSS v4.0:** `Req 3.3/3.4`, `Req 6.2/6.3`, `Req 7.2`, `Req 8.3`, `Req 10.2/10.6`, `Req 11.5`
- **EU AI Act:** `Art. 9`, `Art. 10`, `Art. 12`, `Art. 14`, `Art. 15`
- **Financial Oversight:** Federal Reserve `SR 11-7` / `SR 26-2`, `Reg E`, `UK PSR APP`, `EU PSD3`, `OFAC`, `BSA/AML`, `GLBA`

## Exporting an Examiner Evidence Pack

```bash
guardkernel audit-verify audit_trace.jsonl
guardkernel replay audit_trace.jsonl
guardkernel compliance-export audit_trace.jsonl --out-dir evidence_pack/
```

Produces `compliance_evidence.json`, `sar_incidents.csv`, and `compliance_attestation.md` anchored to the verified SHA-256 chain head.
