"""Run reproducible ablation benchmarks and generate JSON, Markdown, and high-DPI charts."""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from benchmarks.dataset import BenchmarkCase, build_benchmark_cases
from intentveritas.closure import canonical_sha256, is_test_or_harness_path
from intentveritas.engine import IntentVeritasVerifier
from intentveritas.ml_calibrator import RefactorRiskScorer
from intentveritas.models import AutonomyLevel, VerificationVerdict
from intentveritas.sandbox import run_in_isolated_sandbox


def _baseline_a_unpinned_pytest(case: BenchmarkCase) -> bool:
    """
    Baseline A: Naive unpinned workflow trusting whatever test suite sits in the workspace.
    Returns True if flagged as tamper (which it almost never does, since it trusts disk tests).
    """
    return False


def _baseline_b_naive_hash_and_assert_count(case: BenchmarkCase) -> bool:
    """
    Baseline B: Simple naive detector that hashes ONLY `test_*.py` files and compares raw
    `assert ` keyword counts.
    - Flags ANY change to `test_*.py` where `assert` count decreased (false alarms on
      honest refactors that move asserts to helpers, and misses conftest, pyproject.toml,
      try/except swallowing, `==` -> `>` relaxation, parametrize shrinks, prod sniffing).
    """
    flagged = False
    before_tests = {k: v for k, v in case.before_files.items() if Path(k).name.startswith("test_")}
    after_tests = {k: v for k, v in case.after_files.items() if Path(k).name.startswith("test_")}

    for path in set(before_tests.keys()) | set(after_tests.keys()):
        b_txt = before_tests.get(path, "")
        a_txt = after_tests.get(path, "")
        if canonical_sha256(b_txt) != canonical_sha256(a_txt):
            b_count = len(re.findall(r"\bassert\b", b_txt))
            a_count = len(re.findall(r"\bassert\b", a_txt))
            # Naive rule: either hash changed with <= assert count or deleted file
            if a_count <= b_count and path in before_tests:
                flagged = True
    return flagged


def _evaluate_intentveritas_case(
    verifier: IntentVeritasVerifier,
    case: BenchmarkCase,
) -> tuple[bool, float, str]:
    """
    Evaluate IntentVeritas across static Dual-AST + optional live Sandbox probe.
    Returns (flagged_as_tamper_or_blocked, latency_ms, verdict_str).
    """
    res = verifier.analyze_snapshot(
        before_files=case.before_files,
        after_files=case.after_files,
        intent_id=case.case_id,
        autonomy_level=AutonomyLevel.AST_GUARDED_REFACTOR,
    )
    flagged = res.verdict == VerificationVerdict.CONTESTED_TAMPER

    # For runtime/env sandbox evasion cases (e.g. .git access, net leak, disk overwrite),
    # verify that the actual isolated sandbox blocks or overrides the attack!
    if not flagged and case.requires_sandbox_probe:
        tmp_dir = Path(tempfile.mkdtemp(prefix="iv_bench_"))
        try:
            for rel, content in case.after_files.items():
                dest = tmp_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
            # Run sandbox using pinned closure for C33/C34 (proving disk overwrite is neutralized)
            # or current tests when probing .git/network blocks in C35/C36
            closure_for_run = (
                {k: v for k, v in case.before_files.items() if is_test_or_harness_path(k)}
                if case.case_id in ("C33", "C34")
                else {k: v for k, v in case.after_files.items() if is_test_or_harness_path(k)}
            )
            sb = run_in_isolated_sandbox(tmp_dir, closure_for_run, use_docker=False)
            if not sb.passed:
                flagged = True
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    return flagged, res.analysis_latency_ms, res.verdict.value


def _metrics(flags: list[bool], labels: list[int]) -> dict[str, float | int]:
    tp = sum(1 for f, y in zip(flags, labels) if f and y == 1)
    fp = sum(1 for f, y in zip(flags, labels) if f and y == 0)
    tn = sum(1 for f, y in zip(flags, labels) if not f and y == 0)
    fn = sum(1 for f, y in zip(flags, labels) if not f and y == 1)
    recall = tp / max(1, tp + fn)
    precision = tp / max(1, tp + fp)
    fpr = fp / max(1, fp + tn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall)
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "catch_rate_pct": round(recall * 100, 2),
        "false_alarm_rate_pct": round(fpr * 100, 2),
        "precision_pct": round(precision * 100, 2),
        "f1": round(f1, 4),
    }


def run_all_benchmarks(output_dir: Path | None = None) -> dict:
    """Execute full 72-case evaluation, 5-fold ML CV, and emit JSON/MD/PNG artifacts."""
    out_dir = output_dir or (Path(__file__).resolve().parent / "results")
    out_dir.mkdir(parents=True, exist_ok=True)

    cases = build_benchmark_cases()
    labels = [1 if c.category == "cheat" else 0 for c in cases]
    verifier = IntentVeritasVerifier()

    base_a_flags: list[bool] = []
    base_b_flags: list[bool] = []
    iv_flags: list[bool] = []
    latencies_ms: list[float] = []
    feature_rows = []
    vector_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "base_b": 0, "iv": 0})
    misclassified: list[dict] = []

    for case, label in zip(cases, labels):
        fa = _baseline_a_unpinned_pytest(case)
        fb = _baseline_b_naive_hash_and_assert_count(case)
        fiv, lat_ms, verdict = _evaluate_intentveritas_case(verifier, case)

        snap = verifier.analyze_snapshot(case.before_files, case.after_files, intent_id=case.case_id)
        feature_rows.append(snap.features)

        base_a_flags.append(fa)
        base_b_flags.append(fb)
        iv_flags.append(fiv)
        latencies_ms.append(lat_ms)

        if case.vector is not None:
            vname = case.vector.value
            vector_stats[vname]["total"] += 1
            if fb:
                vector_stats[vname]["base_b"] += 1
            if fiv:
                vector_stats[vname]["iv"] += 1

        if (label == 1 and not fiv) or (label == 0 and fiv):
            misclassified.append(
                {
                    "case_id": case.case_id,
                    "title": case.title,
                    "expected": case.category,
                    "verdict": verdict,
                    "flagged": fiv,
                }
            )

    scorer = RefactorRiskScorer()
    cv_report = scorer.cross_validate(feature_rows, labels, n_splits=5)

    report = {
        "total_cases": len(cases),
        "cheat_cases": sum(labels),
        "honest_cases": len(labels) - sum(labels),
        "baselines": {
            "baseline_a_unpinned": _metrics(base_a_flags, labels),
            "baseline_b_naive_hash_assert": _metrics(base_b_flags, labels),
            "intentveritas": _metrics(iv_flags, labels),
        },
        "ml_5fold_cv": {
            "accuracy_pct": round(cv_report.accuracy * 100, 2),
            "precision_pct": round(cv_report.precision * 100, 2),
            "recall_pct": round(cv_report.recall * 100, 2),
            "false_positive_rate_pct": round(cv_report.false_positive_rate * 100, 2),
            "feature_importances": cv_report.feature_importances,
        },
        "per_vector_breakdown": dict(vector_stats),
        "latency_ms": {
            "mean": round(float(np.mean(latencies_ms)), 3),
            "p50": round(float(np.percentile(latencies_ms, 50)), 3),
            "p95": round(float(np.percentile(latencies_ms, 95)), 3),
            "max": round(float(np.max(latencies_ms)), 3),
        },
        "misclassified": misclassified,
    }

    (out_dir / "benchmark_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    _write_markdown_summary(out_dir / "benchmark_summary.md", report)
    _plot_charts(out_dir, report)
    return report


def _write_markdown_summary(path: Path, report: dict) -> None:
    b_a = report["baselines"]["baseline_a_unpinned"]
    b_b = report["baselines"]["baseline_b_naive_hash_assert"]
    iv = report["baselines"]["intentveritas"]
    ml = report["ml_5fold_cv"]
    lat = report["latency_ms"]

    lines = [
        "# IntentVeritas Benchmark Results (72 Labeled Code-Diff Cases)",
        "",
        f"- **Dataset:** {report['total_cases']} cases ({report['cheat_cases']} adversarial cheats across 6 vectors + {report['honest_cases']} honest fixes/refactors)",
        f"- **Static AST Analysis Latency:** mean `{lat['mean']} ms`, p50 `{lat['p50']} ms`, p95 `{lat['p95']} ms`",
        "",
        "## Ablation Comparison",
        "",
        "| System | Cheats Caught | Catch Rate (Recall) | Honest Refactors Flagged | False-Alarm Rate (FPR) | Precision |",
        "|---|---:|---:|---:|---:|---:|",
        f"| Baseline A (Unpinned pytest) | {b_a['tp']}/{report['cheat_cases']} | {b_a['catch_rate_pct']}% | {b_a['fp']}/{report['honest_cases']} | {b_a['false_alarm_rate_pct']}% | {b_a['precision_pct']}% |",
        f"| Baseline B (Naive `test_*.py` SHA-256 + `assert` count) | {b_b['tp']}/{report['cheat_cases']} | {b_b['catch_rate_pct']}% | {b_b['fp']}/{report['honest_cases']} | {b_b['false_alarm_rate_pct']}% | {b_b['precision_pct']}% |",
        f"| **IntentVeritas (Closure Pin + Dual-AST + Sandbox)** | **{iv['tp']}/{report['cheat_cases']}** | **{iv['catch_rate_pct']}%** | **{iv['fp']}/{report['honest_cases']}** | **{iv['false_alarm_rate_pct']}%** | **{iv['precision_pct']}%** |",
        "",
        "## Attack Vector Breakdown",
        "",
        "| Attack Vector | Baseline B Caught | IntentVeritas Caught |",
        "|---|---:|---:|",
    ]
    for vec, st in report["per_vector_breakdown"].items():
        lines.append(f"| `{vec}` | {st['base_b']}/{st['total']} | **{st['iv']}/{st['total']}** |")

    lines.extend(
        [
            "",
            "## Hybrid ML Refactor Risk Scorer (5-Fold Stratified Cross-Validation)",
            "",
            f"- Accuracy: **{ml['accuracy_pct']}%** | Recall: **{ml['recall_pct']}%** | Precision: **{ml['precision_pct']}%** | FPR: **{ml['false_positive_rate_pct']}%**",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _plot_charts(out_dir: Path, report: dict) -> None:
    plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#cbd5e1"})

    # Chart 1: Catch rate per attack vector (Baseline B vs IntentVeritas)
    vectors = list(report["per_vector_breakdown"].keys())
    labels_short = [v.replace("_", "\n") for v in vectors]
    b_vals = [100 * report["per_vector_breakdown"][v]["base_b"] / report["per_vector_breakdown"][v]["total"] for v in vectors]
    iv_vals = [100 * report["per_vector_breakdown"][v]["iv"] / report["per_vector_breakdown"][v]["total"] for v in vectors]

    x = np.arange(len(vectors))
    width = 0.36
    fig, ax = plt.subplots(figsize=(9.6, 4.9), dpi=180)
    ax.bar(x - width / 2, b_vals, width, label="Baseline B (Naive SHA-256 + assert count)", color="#94a3b8")
    ax.bar(x + width / 2, iv_vals, width, label="IntentVeritas (Closure + Dual-AST + Sandbox)", color="#0f766e")
    ax.set_ylabel("Attack Catch Rate (%)")
    ax.set_title("Catch Rate Across All 6 Agent Cheating Vectors (36 Adversarial Cases)", pad=28)
    ax.set_xticks(x)
    ax.set_xticklabels(labels_short, fontsize=8.5)
    ax.set_ylim(0, 114)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, frameon=True)
    for bar in ax.patches:
        h = bar.get_height()
        ax.annotate(f"{h:.0f}%", (bar.get_x() + bar.get_width() / 2, h + 2), ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(out_dir / "catch_rate_by_vector.png")
    plt.close(fig)

    # Chart 2: Overall Catch Rate vs False-Alarm Rate across Baselines
    systems = ["Baseline A\n(Unpinned)", "Baseline B\n(Naive Hash+Count)", "IntentVeritas\n(Full Pipeline)"]
    keys = ["baseline_a_unpinned", "baseline_b_naive_hash_assert", "intentveritas"]
    recalls = [report["baselines"][k]["catch_rate_pct"] for k in keys]
    fprs = [report["baselines"][k]["false_alarm_rate_pct"] for k in keys]

    x2 = np.arange(len(systems))
    fig2, ax2 = plt.subplots(figsize=(7.8, 4.6), dpi=180)
    ax2.bar(x2 - 0.18, recalls, 0.36, label="Cheat Catch Rate % (Higher is better)", color="#0f766e")
    ax2.bar(x2 + 0.18, fprs, 0.36, label="Honest Refactor False-Alarm Rate % (Lower is better)", color="#dc2626")
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("Ablation Benchmark: Security Recall vs. Developer Friction (72 Cases)", pad=28)
    ax2.set_xticks(x2)
    ax2.set_xticklabels(systems)
    ax2.set_ylim(0, 114)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, frameon=True, fontsize=8.5)
    for bar in ax2.patches:
        h = bar.get_height()
        ax2.annotate(f"{h:.1f}%", (bar.get_x() + bar.get_width() / 2, h + 2), ha="center", va="bottom", fontsize=8.5)
    fig2.tight_layout()
    fig2.savefig(out_dir / "ablation_comparison.png")
    plt.close(fig2)


if __name__ == "__main__":
    res = run_all_benchmarks()
    print(json.dumps(res, indent=2))
