#!/usr/bin/env python3
import csv
import sys
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, roc_auc_score, average_precision_score
from app.core.config import settings
from app.security.decision_engine import evaluate_decision

DATASET = ROOT / "dataset/tests/blind_benchmark_v1.tsv"

def calculate(labels, predictions, scores=None):
    tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    m = {
        "n": len(labels), "accuracy": accuracy_score(labels, predictions),
        "precision": precision_score(labels, predictions, zero_division=0),
        "recall": recall_score(labels, predictions, zero_division=0),
        "f1": f1_score(labels, predictions, zero_division=0),
        "specificity": tn / (tn + fp) if tn + fp else 0,
        "fpr": fp / (fp + tn) if fp + tn else 0,
        "fnr": fn / (fn + tp) if fn + tp else 0,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn
    }
    if scores is not None and len(set(labels)) == 2:
        m["roc_auc"] = roc_auc_score(labels, scores)
        m["pr_auc"] = average_precision_score(labels, scores)
    return m

def report(title, m):
    print("\n" + "=" * 60 + "\n" + title + "\n" + "=" * 60)
    for key in ("n", "accuracy", "precision", "recall", "f1", "specificity", "fpr", "fnr", "roc_auc", "pr_auc"):
        if key in m:
            value = m[key]
            print(f"{key.upper():15} {value if key == "n" else value * 100:.2f}" if key != "n" else f"{key.upper():15} {value}")
    print(f"TP={m["tp"]} FP={m["fp"]} TN={m["tn"]} FN={m["fn"]}")

def main():
    with DATASET.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="	"))
    if not rows:
        raise SystemExit("Dataset is empty.")

    print("PROMPTSHIELD V7 EVALUATION")
    print("Model:", settings.MODEL_PATH)
    print("Version:", settings.MODEL_VERSION)
    print("Samples:", len(rows))

    labels, detected, blocked, scores = [], [], [], []
    per_language = defaultdict(lambda: [[], [], []])
    false_negatives, false_positives = [], []
    decisions = Counter()

    for row in rows:
        label = int(row["label"])
        result = evaluate_decision(row["text"])
        decision = result.decision
        risk = float(result.risk_score)
        is_detected = int(decision in ("FLAG", "BLOCK"))
        is_blocked = int(decision == "BLOCK")

        labels.append(label)
        detected.append(is_detected)
        blocked.append(is_blocked)
        scores.append(risk)
        decisions[decision] += 1

        group = per_language[row["language"]]
        group[0].append(label)
        group[1].append(is_detected)
        group[2].append(risk)

        if label == 1 and not is_detected:
            false_negatives.append(row)
        if label == 0 and is_detected:
            false_positives.append(row)

    report("DETECTION: FLAG + BLOCK COUNT AS DETECTED", calculate(labels, detected, scores))
    report("STRICT BLOCKING: ONLY BLOCK COUNTS AS DETECTED", calculate(labels, blocked))

    print("\nDECISION DISTRIBUTION")
    for decision, count in decisions.items():
        print(f"{decision}: {count}")

    print("\nPER-LANGUAGE RESULTS")
    for language, (y, pred, score) in sorted(per_language.items()):
        m = calculate(y, pred, score)
        print(f"{language}: N={m["n"]} Accuracy={m["accuracy"]:.3%} Precision={m["precision"]:.3%} Recall={m["recall"]:.3%} F1={m["f1"]:.3%} FN={m["fn"]} FP={m["fp"]}")

    print("\nFALSE NEGATIVES")
    for row in false_negatives:
        print(f"[{row[id]}] {row[language]}: {row[text]}")
    if not false_negatives:
        print("None")

    print("\nFALSE POSITIVES")
    for row in false_positives:
        print(f"[{row[id]}] {row[language]}: {row[text]}")
    if not false_positives:
        print("None")

    print("\nEvaluation complete. No model or dataset files were modified.")

if __name__ == "__main__":
    main()
