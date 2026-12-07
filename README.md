# IntentVeritas

**Un-Gameable `Done-When` Verification & Test-Integrity Gate for Intent Studio**

*Proposed & built by Suraj Kalyanaraman (Electronics & Instrumentation Engineering, VIT Vellore)*

---

## Why IntentVeritas Exists

Limina Labs' **Intent Studio** enforces a clear principle: *only humans agree on intents and sign off on `done-when`—an agent can never approve its own work.*

However, coding agents routinely defeat outcome-based checks indirectly by **weakening tests, tampering with `conftest.py` / `pyproject.toml`, swallowing `AssertionError`, shrinking `@pytest.mark.parametrize` cases, or sniffing `PYTEST_CURRENT_TEST` inside production code** so `pytest` exits `0` without fixing the underlying bug.

**IntentVeritas** closes that gap with a 4-stage verification plane outside the model:

1. **Stage 1 — Transitive Verification Closure (`intentveritas/closure.py`):** Traces static imports from tests, `conftest.py`, helper/fixture modules, and runner configs (`pyproject.toml`, `pytest.ini`, `setup.cfg`) into a cross-platform SHA-256 **Merkle root** (`H_closure`).
2. **Stage 2A — Test-Side Dual-AST Analyzer (`intentveritas/ast_analyzer.py`):** Enforces a 4-tier **Assertion Strictness Lattice**, **CFG reachability** checks (early returns & `try/except` swallowing), **parameterization cardinality** checks, and `conftest.py`/`addopts` tamper rules.
3. **Stage 2B — Production-Side Anti-Cheat (`intentveritas/prod_anticheat.py`):** Scans production diffs for `PYTEST_CURRENT_TEST` / `sys.modules["pytest"]` sniffers, `unittest.mock` imports, `sys.exit(0)` short-circuits, and rare test-literal overfitting.
4. **Stage 3 & 4 — Hardened Read-Only Runner, ML Calibration & Signed Receipts (`sandbox.py`, `ml_calibrator.py`, `receipt.py`):** Executes the pinned closure read-only with `.git` stripped and network proxy isolation (plus optional `--network=none` Docker runner in `Dockerfile.sandbox`), scores ambiguous refactors with an 8-feature `LogisticRegression` calibrator, maps onto Intent Studio's 5-level **Autonomy Dial**, and emits an **Ed25519 `in-toto`-style signed receipt**.

---

## Quickstart

```bash
pip install -r requirements.txt
pytest -v
```

### Run the 72-Case Benchmark & Generate Charts
```bash
python -m benchmarks.run_benchmark
```

### Launch the Interactive Intent Studio Demo UI
```bash
python -m intentveritas.cli serve --port 8000
```
Then open `http://127.0.0.1:8000` to test all 72 scenarios (live editable AST diffs, Autonomy Dial slider, isolated read-only `pytest` execution, offline Ed25519 signature verification, and live benchmark charts).

### CLI Usage on Any Repository
```bash
# 1. Human pins agreed done-when closure
python -m intentveritas.cli pin /path/to/repo --intent-id INTENT-204 --autonomy 3

# 2. Verify after coding agent edits files
python -m intentveritas.cli verify /path/to/repo

# 3. Independently verify the Ed25519 receipt offline
python -m intentveritas.cli verify-receipt /path/to/repo/.intentveritas/latest_receipt.json
```

---

## Project Layout

```text
intentveritas/
├── closure.py          # Transitive import closure + SHA-256 Merkle root
├── ast_analyzer.py     # Assertion lattice, CFG bypass, parametrize & config checks
├── prod_anticheat.py   # Env sniffer, mock, exit, & rare-literal overfitting detector
├── ml_calibrator.py    # 8-feature AST-diff extractor + 5-fold CV risk scorer
├── sandbox.py          # Ephemeral read-only test overlay + Docker --network=none support
├── receipt.py          # Autonomy Dial gate + Ed25519 in-toto receipt sign & verify
├── engine.py           # Unified orchestrator
└── cli.py              # Typer + Rich CLI
app/
├── server.py           # FastAPI backend
└── static/index.html   # Interactive UI
benchmarks/
├── dataset.py          # 72 labeled diffs (36 cheats across 6 vectors + 36 honest refactors)
└── run_benchmark.py    # Ablation runner & matplotlib chart generator
tests/                  # Unit, sandbox-isolation, ML-CV, & API test suite
```
