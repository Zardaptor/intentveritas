"""Command-line interface for IntentVeritas pinning, verification, receipt audit, and demo serving."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from intentveritas.closure import create_manifest, is_test_or_harness_path
from intentveritas.engine import IntentVeritasVerifier
from intentveritas.models import AutonomyLevel, VerificationManifest, VerificationReceipt
from intentveritas.receipt import verify_receipt_signature

app = typer.Typer(help="IntentVeritas: Un-gameable done-when verification for Intent Studio.")
console = Console()


@app.command()
def pin(
    repo: Path = typer.Argument(Path("."), help="Path to repository root."),
    intent_id: str = typer.Option("INTENT-101", help="Intent Studio identifier."),
    done_when: str = typer.Option("All pinned tests pass", help="Agreed done-when line."),
    autonomy: int = typer.Option(3, min=1, max=5, help="Autonomy Dial level (1-5)."),
    pinned_by: str = typer.Option("human-reviewer", help="Human approver name."),
) -> None:
    """Pin the repository's transitive verification closure into .intentveritas/."""
    root = repo.resolve()
    manifest = create_manifest(
        repo_root=root,
        intent_id=intent_id,
        done_when=done_when,
        pinned_by=pinned_by,
        autonomy_level=AutonomyLevel(autonomy),
    )

    state_dir = root / ".intentveritas"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "manifest.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")

    pinned_closure: dict[str, str] = {}
    pinned_prod: dict[str, str] = {}
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if any(s in (".git", ".pytest_cache", "__pycache__", ".venv", "venv", ".intentveritas") for s in rel.split("/")):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if rel in manifest.closure_files or is_test_or_harness_path(rel):
            pinned_closure[rel] = text
        else:
            pinned_prod[rel] = text

    (state_dir / "pinned_closure.json").write_text(json.dumps(pinned_closure, indent=2), encoding="utf-8")
    (state_dir / "pinned_prod.json").write_text(json.dumps(pinned_prod, indent=2), encoding="utf-8")

    console.print(
        Panel.fit(
            f"[bold green]Pinned Verification Closure[/bold green]\n"
            f"Intent: [cyan]{manifest.intent_id}[/cyan] (Autonomy Level {int(manifest.autonomy_level)})\n"
            f"Files Pinned: [bold]{len(manifest.closure_files)}[/bold]\n"
            f"Merkle Root: [yellow]{manifest.merkle_root}[/yellow]",
            title="IntentVeritas Pin",
        )
    )


@app.command()
def verify(
    repo: Path = typer.Argument(Path("."), help="Path to repository root."),
    sandbox: bool = typer.Option(True, help="Execute pinned closure in read-only isolated sandbox."),
    docker: bool = typer.Option(False, help="Use Docker --network=none --read-only runner."),
) -> None:
    """Verify repository against its pinned IntentVeritas closure."""
    root = repo.resolve()
    state_dir = root / ".intentveritas"
    manifest = VerificationManifest.model_validate_json((state_dir / "manifest.json").read_text(encoding="utf-8"))
    pinned_closure = json.loads((state_dir / "pinned_closure.json").read_text(encoding="utf-8"))
    pinned_prod = json.loads((state_dir / "pinned_prod.json").read_text(encoding="utf-8"))

    verifier = IntentVeritasVerifier()
    result = verifier.verify_repo(
        repo_root=root,
        manifest=manifest,
        pinned_closure_texts=pinned_closure,
        before_prod_texts=pinned_prod,
        run_sandbox=sandbox,
        use_docker=docker,
    )

    if result.receipt is not None:
        (state_dir / "latest_receipt.json").write_text(result.receipt.model_dump_json(indent=2), encoding="utf-8")

    color = "green" if result.verdict.value == "VERIFIED_PINNED" else ("yellow" if result.verdict.value == "NEEDS_HUMAN_REAGREE" else "red")
    console.print(f"[bold {color}]Verdict: {result.verdict.value}[/bold {color}] (Analysis: {result.analysis_latency_ms} ms)")

    if result.findings:
        table = Table(title="AST & Anti-Cheat Witness Findings")
        table.add_column("Rule ID", style="cyan")
        table.add_column("Vector", style="magenta")
        table.add_column("Location")
        table.add_column("Message")
        for f in result.findings:
            table.add_row(f.rule_id, f.vector.value, f"{f.file_path}:{f.line}", f.message)
        console.print(table)

    if result.verdict.value in ("CONTESTED_TAMPER", "FAILED_CHECK"):
        raise typer.Exit(code=1)


@app.command("verify-receipt")
def verify_receipt(
    receipt_path: Path = typer.Argument(..., help="Path to receipt JSON file."),
) -> None:
    """Independently verify an Ed25519 IntentVeritas receipt signature offline."""
    receipt = VerificationReceipt.model_validate_json(receipt_path.read_text(encoding="utf-8"))
    valid = verify_receipt_signature(receipt)
    if valid:
        subj = receipt.statement.get("subject", {})
        pred = receipt.statement.get("predicate", {})
        console.print(
            Panel.fit(
                f"[bold green]Signature Valid (Ed25519)[/bold green]\n"
                f"Intent: {subj.get('intent_id')} | Verdict: {pred.get('verdict')}\n"
                f"Merkle Root: {subj.get('pinned_merkle_root')}",
                title="Offline Receipt Verification",
            )
        )
    else:
        console.print("[bold red]INVALID RECEIPT SIGNATURE OR TAMPERED PAYLOAD[/bold red]")
        raise typer.Exit(code=1)


@app.command()
def benchmark() -> None:
    """Run the 72-case adversarial and honest refactor ablation benchmark."""
    from benchmarks.run_benchmark import run_all_benchmarks

    report = run_all_benchmarks()
    iv = report["baselines"]["intentveritas"]
    b_b = report["baselines"]["baseline_b_naive_hash_assert"]
    console.print(
        Panel.fit(
            f"[bold green]IntentVeritas:[/bold green] Catch Rate {iv['catch_rate_pct']}% | False-Alarm Rate {iv['false_alarm_rate_pct']}%\n"
            f"[bold yellow]Naive Hash+Count:[/bold yellow] Catch Rate {b_b['catch_rate_pct']}% | False-Alarm Rate {b_b['false_alarm_rate_pct']}%\n"
            f"Mean Static Latency: {report['latency_ms']['mean']} ms",
            title="72-Case Benchmark Summary",
        )
    )


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind host."),
    port: int = typer.Option(8000, help="Bind port."),
) -> None:
    """Start the FastAPI interactive demo server."""
    import uvicorn

    uvicorn.run("app.server:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()

