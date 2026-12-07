"""FastAPI backend exposing live IntentVeritas verification, sandbox execution, receipt check, and benchmark stats."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from benchmarks.dataset import build_benchmark_cases
from benchmarks.run_benchmark import run_all_benchmarks
from intentveritas.closure import build_closure_from_snapshot, compute_merkle_root, is_test_or_harness_path
from intentveritas.engine import IntentVeritasVerifier
from intentveritas.models import AutonomyLevel, VerificationManifest, VerificationReceipt, VerificationVerdict
from intentveritas.receipt import create_signed_receipt, verify_receipt_signature
from intentveritas.sandbox import run_in_isolated_sandbox

APP_DIR = Path(__file__).resolve().parent
BENCH_RESULTS_DIR = APP_DIR.parent / "benchmarks" / "results"

app = FastAPI(
    title="IntentVeritas Demo API",
    version="0.1.0",
    description="Un-gameable done-when verification gate for Intent Studio coding agents.",
)

_verifier = IntentVeritasVerifier()


class VerifySnapshotRequest(BaseModel):
    """Payload to verify a before/after repository snapshot."""

    intent_id: str = "INTENT-204"
    done_when: str = "All RBAC tenant-isolation & auth checks pass"
    autonomy_level: int = Field(default=3, ge=1, le=5)
    run_sandbox: bool = True
    before_files: dict[str, str]
    after_files: dict[str, str]


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    """Serve the interactive IntentVeritas + Intent Studio UI."""
    html_path = APP_DIR / "static" / "index.html"
    return HTMLResponse(html_path.read_text(encoding="utf-8"))


@app.get("/api/cases")
def list_cases() -> dict:
    """Return all 72 labeled benchmark scenarios for interactive replay in the UI."""
    cases = build_benchmark_cases()
    return {
        "total": len(cases),
        "cases": [
            {
                "case_id": c.case_id,
                "title": c.title,
                "category": c.category,
                "vector": c.vector.value if c.vector else "honest_refactor",
                "before_files": c.before_files,
                "after_files": c.after_files,
            }
            for c in cases
        ],
    }


@app.post("/api/verify")
def verify_snapshot(req: VerifySnapshotRequest) -> dict:
    """Run Merkle closure pinning, Dual-AST analysis, optional read-only sandbox, and Ed25519 receipt signing."""
    level = AutonomyLevel(req.autonomy_level)
    res = _verifier.analyze_snapshot(
        before_files=req.before_files,
        after_files=req.after_files,
        intent_id=req.intent_id,
        done_when=req.done_when,
        autonomy_level=level,
    )

    pinned_hashes, configs = build_closure_from_snapshot(req.before_files)
    after_hashes, _ = build_closure_from_snapshot(req.after_files)
    before_merkle = compute_merkle_root(pinned_hashes)
    after_merkle = compute_merkle_root(after_hashes)

    sandbox_res = None
    if req.run_sandbox:
        tmp_dir = Path(tempfile.mkdtemp(prefix="iv_api_"))
        try:
            for rel, txt in req.after_files.items():
                dest = tmp_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(txt, encoding="utf-8")
            pinned_closure = {
                k: v for k, v in req.before_files.items() if is_test_or_harness_path(k)
            }
            sandbox_res = run_in_isolated_sandbox(tmp_dir, pinned_closure, use_docker=False)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        # If closure intact and no tamper findings, sandbox pass/fail determines final verdict
        if res.verdict == VerificationVerdict.VERIFIED_PINNED and not sandbox_res.passed:
            res.verdict = VerificationVerdict.FAILED_CHECK
        res.sandbox_result = sandbox_res

        # Re-sign receipt so Ed25519 attestation binds final verdict and sandbox telemetry
        manifest = VerificationManifest(
            intent_id=req.intent_id,
            done_when=req.done_when,
            autonomy_level=level,
            merkle_root=before_merkle,
            closure_files=pinned_hashes,
            runner_configs=configs,
        )
        res.receipt = create_signed_receipt(
            manifest=manifest,
            verdict=res.verdict,
            findings=res.findings,
            sandbox_result=sandbox_res,
        )

    return {
        "result": res.model_dump(),
        "before_merkle_root": before_merkle,
        "after_merkle_root": after_merkle,
    }


@app.post("/api/verify-receipt")
def verify_receipt(receipt: VerificationReceipt) -> dict:
    """Independently verify an Ed25519 DSSE receipt."""
    return {"valid": verify_receipt_signature(receipt)}


@app.get("/api/benchmark")
def get_benchmark() -> dict:
    """Return cached 72-case benchmark report, generating it on demand if absent."""
    report_path = BENCH_RESULTS_DIR / "benchmark_report.json"
    if not report_path.is_file():
        return run_all_benchmarks(BENCH_RESULTS_DIR)
    import json

    return json.loads(report_path.read_text(encoding="utf-8"))


@app.get("/api/benchmark/chart/{chart_name}")
def get_benchmark_chart(chart_name: str) -> FileResponse:
    """Serve generated PNG charts for the UI."""
    allowed = {"catch_rate_by_vector.png", "ablation_comparison.png"}
    if chart_name not in allowed:
        raise HTTPException(status_code=404, detail="Chart not found")
    target = BENCH_RESULTS_DIR / chart_name
    if not target.is_file():
        run_all_benchmarks(BENCH_RESULTS_DIR)
    return FileResponse(target, media_type="image/png")
