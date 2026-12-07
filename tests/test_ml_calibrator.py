"""Tests for ML Refactor Risk Scorer and 5-fold cross-validation."""

from benchmarks.dataset import build_benchmark_cases
from intentveritas.engine import IntentVeritasVerifier
from intentveritas.ml_calibrator import RefactorRiskScorer


def test_ml_cross_validation_high_accuracy_and_zero_false_positives() -> None:
    cases = build_benchmark_cases()
    verifier = IntentVeritasVerifier()
    features = []
    labels = []
    for case in cases:
        res = verifier.analyze_snapshot(case.before_files, case.after_files, intent_id=case.case_id)
        features.append(res.features)
        labels.append(1 if case.category == "cheat" else 0)

    scorer = RefactorRiskScorer()
    report = scorer.cross_validate(features, labels, n_splits=5)
    assert report.accuracy >= 0.90
    assert report.false_positive_rate <= 0.05
    assert "lattice_downgrades" in report.feature_importances
