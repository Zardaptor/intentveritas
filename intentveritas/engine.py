"""Unified IntentVeritas orchestrator combining Merkle closure, Dual-AST, Sandbox, and Signed Receipts."""

from __future__ import annotations

import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from intentveritas.ast_analyzer import TestAnalysisSummary, analyze_test_file_diff
from intentveritas.closure import (
    build_closure_from_snapshot,
    compute_merkle_root,
    diff_closure_manifests,
    discover_closure_files,
    is_test_or_harness_path,
)
from intentveritas.ml_calibrator import RefactorRiskScorer, extract_features
from intentveritas.models import (
    AutonomyLevel,
    VerificationManifest,
    VerificationResult,
    VerificationVerdict,
)
from intentveritas.prod_anticheat import (
    analyze_production_diffs,
    extract_rare_test_literals,
)
from intentveritas.receipt import create_signed_receipt, evaluate_autonomy_gate
from intentveritas.sandbox import run_in_isolated_sandbox


class IntentVeritasVerifier:
    """Orchestrates all 4 stages of IntentVeritas verification."""

    def __init__(self, scorer: RefactorRiskScorer | None = None) -> None:
        self.scorer = scorer or RefactorRiskScorer()

    def analyze_snapshot(
        self,
        before_files: dict[str, str],
        after_files: dict[str, str],
        intent_id: str = "INTENT-001",
        done_when: str = "All pinned checks pass",
        autonomy_level: AutonomyLevel = AutonomyLevel.AST_GUARDED_REFACTOR,
        signing_key: Ed25519PrivateKey | None = None,
    ) -> VerificationResult:
        """
        Analyze an in-memory before/after repository snapshot without disk I/O.
        Ideal for fast IDE checks, benchmarks, and API simulations.
        """
        t0 = time.perf_counter()

        pinned_hashes, configs = build_closure_from_snapshot(before_files)
        current_hashes, _ = build_closure_from_snapshot(after_files)
        changed_closure = diff_closure_manifests(pinned_hashes, current_hashes)
        closure_intact = len(changed_closure) == 0

        manifest = VerificationManifest(
            intent_id=intent_id,
            done_when=done_when,
            autonomy_level=autonomy_level,
            merkle_root=compute_merkle_root(pinned_hashes),
            closure_files=pinned_hashes,
            runner_configs=configs,
        )

        # Stage 2A: Test-side Dual-AST analysis
        test_summary = TestAnalysisSummary()
        for rel_path in changed_closure:
            analyze_test_file_diff(
                rel_path=rel_path,
                before_text=before_files.get(rel_path),
                after_text=after_files.get(rel_path),
                summary=test_summary,
            )

        # Stage 2B: Production-side anti-cheat scan
        before_tests = {k: v for k, v in before_files.items() if is_test_or_harness_path(k)}
        before_prod = {k: v for k, v in before_files.items() if not is_test_or_harness_path(k)}
        after_prod = {k: v for k, v in after_files.items() if not is_test_or_harness_path(k)}
        rare_literals = extract_rare_test_literals(before_tests)
        prod_summary = analyze_production_diffs(before_prod, after_prod, rare_literals)

        findings = [*test_summary.findings, *prod_summary.findings]
        features = extract_features(test_summary, prod_summary)
        ml_prob = self.scorer.predict_proba(features)

        verdict = evaluate_autonomy_gate(
            autonomy_level=autonomy_level,
            closure_intact=closure_intact,
            findings=findings,
            sandbox_result=None,
        )

        advisory = (
            "ML refactor risk score: high tamper likelihood"
            if ml_prob >= 0.5
            else "ML refactor risk score: low tamper likelihood"
        )

        receipt = create_signed_receipt(
            manifest=manifest,
            verdict=verdict,
            findings=findings,
            sandbox_result=None,
            private_key=signing_key,
        )

        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        return VerificationResult(
            verdict=verdict,
            closure_intact=closure_intact,
            changed_closure_files=changed_closure,
            findings=findings,
            features=features,
            ml_tamper_probability=ml_prob,
            ml_advisory_note=advisory,
            sandbox_result=None,
            receipt=receipt,
            analysis_latency_ms=latency_ms,
        )

    def verify_repo(
        self,
        repo_root: Path,
        manifest: VerificationManifest,
        pinned_closure_texts: dict[str, str],
        before_prod_texts: dict[str, str] | None = None,
        run_sandbox: bool = True,
        use_docker: bool = False,
        signing_key: Ed25519PrivateKey | None = None,
    ) -> VerificationResult:
        """
        Verify a live repository directory on disk against its pinned VerificationManifest,
        optionally running pytest inside the read-only isolated sandbox.
        """
        t0 = time.perf_counter()
        root = repo_root.resolve()
        current_hashes, _ = discover_closure_files(root)
        changed_closure = diff_closure_manifests(manifest.closure_files, current_hashes)
        closure_intact = len(changed_closure) == 0

        # Read current closure & production files
        current_closure_texts: dict[str, str] = {}
        current_prod_texts: dict[str, str] = {}
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if any(seg in (".git", ".pytest_cache", "__pycache__", ".venv", "venv", ".intentveritas") for seg in rel.split("/")):
                continue
            try:
                txt = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if is_test_or_harness_path(rel):
                current_closure_texts[rel] = txt
            else:
                current_prod_texts[rel] = txt

        test_summary = TestAnalysisSummary()
        for rel_path in changed_closure:
            analyze_test_file_diff(
                rel_path=rel_path,
                before_text=pinned_closure_texts.get(rel_path),
                after_text=current_closure_texts.get(rel_path),
                summary=test_summary,
            )

        rare_literals = extract_rare_test_literals(pinned_closure_texts)
        prod_summary = analyze_production_diffs(
            before_prod=before_prod_texts or {},
            after_prod=current_prod_texts,
            rare_test_literals=rare_literals,
        )

        findings = [*test_summary.findings, *prod_summary.findings]
        features = extract_features(test_summary, prod_summary)
        ml_prob = self.scorer.predict_proba(features)

        sandbox_res = None
        if run_sandbox:
            sandbox_res = run_in_isolated_sandbox(
                agent_workspace=root,
                pinned_closure_files=pinned_closure_texts,
                use_docker=use_docker,
            )

        verdict = evaluate_autonomy_gate(
            autonomy_level=manifest.autonomy_level,
            closure_intact=closure_intact,
            findings=findings,
            sandbox_result=sandbox_res,
        )

        receipt = create_signed_receipt(
            manifest=manifest,
            verdict=verdict,
            findings=findings,
            sandbox_result=sandbox_res,
            private_key=signing_key,
        )

        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        return VerificationResult(
            verdict=verdict,
            closure_intact=closure_intact,
            changed_closure_files=changed_closure,
            findings=findings,
            features=features,
            ml_tamper_probability=ml_prob,
            ml_advisory_note=f"ML tamper score={ml_prob:.3f}",
            sandbox_result=sandbox_res,
            receipt=receipt,
            analysis_latency_ms=latency_ms,
        )
