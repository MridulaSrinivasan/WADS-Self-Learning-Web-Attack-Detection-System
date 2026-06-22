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
    classification_report,
)


@dataclass(frozen=True)
class EvaluationResult:
    """Evaluation metrics for a trained model."""

    metrics: dict[str, float]
    confusion_matrix: list[list[int]]
    class_labels: list[int]
    notes: list[str] = field(default_factory=list)
    per_class: dict[str, dict[str, float]] = field(default_factory=dict)


def evaluate_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    probabilities: Optional[np.ndarray] = None,
) -> EvaluationResult:
    """Compute classification metrics without inventing unavailable values."""
    labels = sorted(np.unique(np.concatenate([y_true, y_pred])).tolist())
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, average="macro", zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, average="macro", zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
    }
    matrix = confusion_matrix(y_true, y_pred, labels=labels)
    notes = []
    normal_index = labels.index(0) if 0 in labels else 0
    normal_label = labels[normal_index]
    attack_true = y_true != normal_label
    attack_pred = y_pred != normal_label
    benign_mask = ~attack_true
    metrics["fpr"] = float(np.mean(attack_pred[benign_mask])) if np.any(benign_mask) else 0.0
    metrics["fnr"] = float(np.mean(~attack_pred[attack_true])) if np.any(attack_true) else 0.0
    metrics["attack_recall"] = float(recall_score(attack_true, attack_pred, zero_division=0))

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
        per_class={
            str(key): {name: float(value) for name, value in values.items() if name != "support"}
            for key, values in classification_report(
                y_true, y_pred, labels=labels, output_dict=True, zero_division=0
            ).items()
            if isinstance(values, dict) and key not in {"macro avg", "weighted avg"}
        },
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
