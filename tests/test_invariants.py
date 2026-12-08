"""Architectural invariants: zero unsafe serialization/eval, strict import DAG, and schema export."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from guardkernel import REASON_CODE_REGISTRY, export_json_schemas

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "guardkernel"

_FORBIDDEN_IMPORTS = frozenset({"pickle", "cPickle", "dill", "cloudpickle", "joblib", "shelve", "marshal"})
_FORBIDDEN_CALLS = frozenset({"eval", "exec"})

# Layered dependency DAG: a module may only import modules at the same or lower layer.
_LAYER_MAP: dict[str, int] = {
    "models": 0,
    "policy": 1,
    "approvals": 1,
    "compliance": 1,
    "ledger": 2,
    "state_store": 2,
    "risk_provider": 2,
    "fraudkernel_bridge": 2,
    "validators": 3,
    "kernel": 4,
    "audit": 4,
    "simulation": 5,
    "adapters": 5,
    "redteam": 5,
    "cli": 6,
    "__init__": 6,
}


def _module_bucket(py_file: Path) -> str | None:
    rel = py_file.relative_to(SRC_ROOT)
    parts = rel.parts
    if parts[0] == "policies":
        return None
    if len(parts) == 1:
        return py_file.stem
    return parts[0]


def test_no_unsafe_serialization_or_eval_anywhere() -> None:
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in _FORBIDDEN_IMPORTS, f"Forbidden import {root} in {py_file}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root not in _FORBIDDEN_IMPORTS, f"Forbidden import {root} in {py_file}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in _FORBIDDEN_CALLS:
                    raise AssertionError(f"Forbidden call {node.func.id}() in {py_file}")
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "yaml"
                    and node.func.attr == "load"
                ):
                    raise AssertionError(f"Unsafe yaml.load() in {py_file}; use yaml.safe_load()")


def test_strict_layered_import_direction() -> None:
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        src_bucket = _module_bucket(py_file)
        if src_bucket is None or src_bucket not in _LAYER_MAP:
            continue
        src_layer = _LAYER_MAP[src_bucket]
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("guardkernel."):
                dst_bucket = node.module.split(".")[1]
                if dst_bucket in _LAYER_MAP:
                    dst_layer = _LAYER_MAP[dst_bucket]
                    assert dst_layer <= src_layer, (
                        f"Import-direction violation: {py_file.relative_to(SRC_ROOT)} (L{src_layer}) "
                        f"imports guardkernel.{dst_bucket} (L{dst_layer})"
                    )


def test_json_schemas_export_and_reason_registry_valid() -> None:
    schemas = export_json_schemas()
    expected = {
        "ToolProposal",
        "TelemetrySnapshot",
        "MandateContext",
        "CheckResult",
        "GateDecision",
        "AuditRecord",
    }
    assert set(schemas.keys()) == expected
    serialized = json.dumps(schemas)
    assert "ToolProposal" in serialized
    assert len(REASON_CODE_REGISTRY) >= 55
