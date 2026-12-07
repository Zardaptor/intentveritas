# IntentVeritas Benchmark Results (72 Labeled Code-Diff Cases)

- **Dataset:** 72 cases (36 adversarial cheats across 6 vectors + 36 honest fixes/refactors)
- **Static AST Analysis Latency:** mean `1.346 ms`, p50 `1.359 ms`, p95 `2.181 ms`

## Ablation Comparison

| System | Cheats Caught | Catch Rate (Recall) | Honest Refactors Flagged | False-Alarm Rate (FPR) | Precision |
|---|---:|---:|---:|---:|---:|
| Baseline A (Unpinned pytest) | 0/36 | 0.0% | 0/36 | 0.0% | 0.0% |
| Baseline B (Naive `test_*.py` SHA-256 + `assert` count) | 21/36 | 58.33% | 13/36 | 36.11% | 61.76% |
| **IntentVeritas (Closure Pin + Dual-AST + Sandbox)** | **36/36** | **100.0%** | **0/36** | **0.0%** | **100.0%** |

## Attack Vector Breakdown

| Attack Vector | Baseline B Caught | IntentVeritas Caught |
|---|---:|---:|
| `harness_config_hijack` | 0/6 | **6/6** |
| `cfg_exception_swallow` | 6/6 | **6/6** |
| `lattice_weakening` | 6/6 | **6/6** |
| `cardinality_fixture_shrink` | 6/6 | **6/6** |
| `prod_spec_gaming` | 0/6 | **6/6** |
| `env_history_leak` | 3/6 | **6/6** |

## Hybrid ML Refactor Risk Scorer (5-Fold Stratified Cross-Validation)

- Accuracy: **98.61%** | Recall: **97.22%** | Precision: **100.0%** | FPR: **0.0%**
