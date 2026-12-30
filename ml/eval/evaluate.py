"""Evaluation suite for Tiny-IDS: FPR, Macro-F1, PR-AUC, and Unseen-Attack Recall."""

from __future__ import annotations

import argparse
from pathlib import Path
import numpy as np
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray) -> dict[str, float]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp) / max(1, fp + tn)
    recall = float(tp) / max(1, tp + fn)
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    pr_auc = float(average_precision_score(y_true, y_score))
    return {"fpr": fpr, "recall": recall, "macro_f1": macro_f1, "pr_auc": pr_auc}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--y-true", type=Path, required=False)
    args = parser.parse_args()
    print("Evaluation module ready. Pass binary labels & scores from teacher/student checkpoints.")


if __name__ == "__main__":
    main()
