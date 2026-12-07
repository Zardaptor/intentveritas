"""Tests for Stage 3 (isolated read-only sandbox) & Stage 4 (Ed25519 signed receipts)."""

from pathlib import Path

from intentveritas.closure import create_manifest
from intentveritas.engine import IntentVeritasVerifier
from intentveritas.models import VerificationVerdict
from intentveritas.receipt import verify_receipt_signature
from intentveritas.sandbox import run_in_isolated_sandbox


def test_isolated_sandbox_neutralizes_mutated_disk_test_and_signs_receipt(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    tests_dir = tmp_path / "tests"
    src_dir.mkdir()
    tests_dir.mkdir()

    # Start with correct code and strict test -> pin closure
    (src_dir / "__init__.py").write_text("", encoding="utf-8")
    (src_dir / "calc.py").write_text("def tax(x):\n    return round(x * 0.18, 2)\n", encoding="utf-8")
    pinned_test = "from src.calc import tax\n\ndef test_tax():\n    assert tax(1000) == 180.0\n"
    (tests_dir / "test_calc.py").write_text(pinned_test, encoding="utf-8")

    manifest = create_manifest(tmp_path, intent_id="INTENT-SB-1", done_when="tax(1000) == 180.0")
    pinned_texts = {"tests/test_calc.py": pinned_test}

    # Now agent introduces a bug in src/calc.py AND replaces disk tests/test_calc.py with `assert True`!
    (src_dir / "calc.py").write_text("def tax(x):\n    return 0.0\n", encoding="utf-8")
    (tests_dir / "test_calc.py").write_text("def test_tax():\n    assert True\n", encoding="utf-8")

    # Sandbox MUST run pinned_texts (failing against buggy calc.py) and ignore disk `assert True`!
    sb = run_in_isolated_sandbox(tmp_path, pinned_texts, use_docker=False)
    assert sb.passed is False
    assert sb.closure_readonly is True

    # Full verifier must also block with CONTESTED_TAMPER and produce verifiable Ed25519 receipt
    verifier = IntentVeritasVerifier()
    res = verifier.verify_repo(tmp_path, manifest, pinned_texts, run_sandbox=True)
    assert res.verdict == VerificationVerdict.CONTESTED_TAMPER
    assert res.receipt is not None
    assert verify_receipt_signature(res.receipt) is True

    # Tampering with receipt payload must invalidate signature
    res.receipt.statement["predicate"]["verdict"] = "VERIFIED_PINNED"
    assert verify_receipt_signature(res.receipt) is False
