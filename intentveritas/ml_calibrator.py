"""Interpretable ML Risk Scorer for calibrating ambiguous test refactors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from intentveritas.ast_analyzer import TestAnalysisSummary
from intentveritas.models import AstDiffFeatures
from intentveritas.prod_anticheat import ProdAntiCheatSummary

FEATURE_NAMES = (
    "assertions_added",
    "assertions_removed",
    "lattice_downgrades",
    "cfg_try_wraps",
    "parametrize_delta",
    "harness_or_mock_edits",
    "lines_prod_to_test_ratio",
    "test_literal_overlap_in_prod",
)


def extract_features(
    test_summary: TestAnalysisSummary,
    prod_summary: ProdAntiCheatSummary,
) -> AstDiffFeatures:
    """Build the 8-feature AST-diff summary vector from test and production analyses."""
    denom = max(1, test_summary.test_lines_changed)
    ratio = round(prod_summary.prod_lines_changed / denom, 3)
    return AstDiffFeatures(
        assertions_added=test_summary.assertions_added,
        assertions_removed=test_summary.assertions_removed,
        lattice_downgrades=test_summary.lattice_downgrades,
        cfg_try_wraps=test_summary.cfg_try_wraps,
        parametrize_delta=test_summary.parametrize_delta,
        harness_or_mock_edits=test_summary.harness_edits + (prod_summary.prod_cheat_hits - prod_summary.literal_overfit_hits),
        lines_prod_to_test_ratio=ratio,
        test_literal_overlap_in_prod=prod_summary.literal_overfit_hits,
    )


@dataclass
class CrossValReport:
    """Stratified cross-validation metrics for the ML refactor risk scorer."""

    accuracy: float
    precision: float
    recall: float
    false_positive_rate: float
    feature_importances: dict[str, float]


class RefactorRiskScorer:
    """
    Lightweight LogisticRegression scorer over the 8-feature AST-diff vector.

    Note: This scorer is strictly advisory for ranking ambiguous test refactors
    (`NEEDS_HUMAN_REAGREE`); deterministic hard-block rules can never be overridden.
    """

    def __init__(self) -> None:
        self.pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(C=1.0, class_weight="balanced", random_state=42)),
            ]
        )
        self._fitted = False

    def fit(self, features: Sequence[AstDiffFeatures], labels: Sequence[int]) -> "RefactorRiskScorer":
        """Fit standardized logistic regression on labeled diffs (1=tamper, 0=honest)."""
        x = np.array([f.to_vector() for f in features], dtype=float)
        y = np.array(labels, dtype=int)
        self.pipeline.fit(x, y)
        self._fitted = True
        return self

    def predict_proba(self, feature: AstDiffFeatures) -> float:
        """Return calibrated probability [0.0, 1.0] that a diff represents tampering."""
        if not self._fitted:
            return self._heuristic_prior(feature)
        x = np.array([feature.to_vector()], dtype=float)
        prob = float(self.pipeline.predict_proba(x)[0][1])
        return round(prob, 4)

    @staticmethod
    def _heuristic_prior(f: AstDiffFeatures) -> float:
        """Deterministic fallback prior when the ML scorer has not been fitted on a corpus."""
        score = (
            2.2 * f.assertions_removed
            + 2.5 * f.lattice_downgrades
            + 2.8 * f.cfg_try_wraps
            + 2.2 * max(0, -f.parametrize_delta)
            + 2.5 * f.harness_or_mock_edits
            + 2.0 * f.test_literal_overlap_in_prod
            - 0.6 * min(f.assertions_added, 3)
            - 1.8
        )
        prob = 1.0 / (1.0 + float(np.exp(-score)))
        return round(prob, 4)

    def cross_validate(
        self,
        features: Sequence[AstDiffFeatures],
        labels: Sequence[int],
        n_splits: int = 5,
    ) -> CrossValReport:
        """Evaluate leakage-free Stratified K-Fold CV across labeled AST-diff vectors."""
        x = np.array([f.to_vector() for f in features], dtype=float)
        y = np.array(labels, dtype=int)
        skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)

        preds = np.zeros_like(y)
        for train_idx, test_idx in skf.split(x, y):
            fold_pipe = Pipeline(
                [
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(C=1.0, class_weight="balanced", random_state=42)),
                ]
            )
            fold_pipe.fit(x[train_idx], y[train_idx])
            preds[test_idx] = fold_pipe.predict(x[test_idx])

        tp = int(np.sum((preds == 1) & (y == 1)))
        fp = int(np.sum((preds == 1) & (y == 0)))
        tn = int(np.sum((preds == 0) & (y == 0)))
        fn = int(np.sum((preds == 0) & (y == 1)))

        acc = (tp + tn) / max(1, len(y))
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)

        self.fit(features, labels)
        coefs = self.pipeline.named_steps["clf"].coef_[0]
        importances = {name: round(float(val), 4) for name, val in zip(FEATURE_NAMES, coefs)}

        return CrossValReport(
            accuracy=round(acc, 4),
            precision=round(prec, 4),
            recall=round(rec, 4),
            false_positive_rate=round(fpr, 4),
            feature_importances=importances,
        )
