"""Model evaluation utilities with real metric calculation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


@dataclass(frozen=True)
class EvaluationResult:
    """Evaluation metrics for a trained model."""

    metrics: dict[str, float]
    confusion_matrix: list[list[int]]
    class_labels: list[int]
    notes: list[str] = field(default_factory=list)


def evaluate_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    probabilities: Optional[np.ndarray] = None,
) -> EvaluationResult:
    """Compute classification metrics without inventing unavailable values."""
    labels = sorted(np.unique(np.concatenate([y_true, y_pred])).tolist())
    average = "binary" if len(labels) == 2 else "weighted"
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, average=average, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, average=average, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, average=average, zero_division=0)),
    }
    matrix = confusion_matrix(y_true, y_pred, labels=labels)
    notes = []
    metrics["fpr"] = _false_positive_rate(matrix)
    metrics["fnr"] = _false_negative_rate(matrix)

    if probabilities is not None:
        try:
            if len(labels) == 2:
                positive_scores = probabilities[:, 1] if probabilities.ndim == 2 else probabilities
                metrics["roc_auc"] = float(roc_auc_score(y_true, positive_scores))
                metrics["pr_auc"] = float(average_precision_score(y_true, positive_scores))
            else:
                metrics["roc_auc"] = float(
                    roc_auc_score(y_true, probabilities, multi_class="ovr", average="weighted")
                )
        except ValueError as exc:
            notes.append(f"AUC unavailable: {exc}")
    else:
        notes.append("AUC unavailable: model did not provide probabilities")

    return EvaluationResult(
        metrics=metrics,
        confusion_matrix=matrix.astype(int).tolist(),
        class_labels=[int(label) for label in labels],
        notes=notes,
    )


def _false_positive_rate(matrix: np.ndarray) -> float:
    if matrix.shape == (2, 2):
        tn, fp, _, _ = matrix.ravel()
        return float(fp / (fp + tn)) if (fp + tn) else 0.0
    false_positives = matrix.sum(axis=0) - np.diag(matrix)
    true_negatives = matrix.sum() - (matrix.sum(axis=1) + matrix.sum(axis=0) - np.diag(matrix))
    denominators = false_positives + true_negatives
    valid = denominators > 0
    return float(np.mean(false_positives[valid] / denominators[valid])) if valid.any() else 0.0


def _false_negative_rate(matrix: np.ndarray) -> float:
    false_negatives = matrix.sum(axis=1) - np.diag(matrix)
    positives = matrix.sum(axis=1)
    valid = positives > 0
    return float(np.mean(false_negatives[valid] / positives[valid])) if valid.any() else 0.0
