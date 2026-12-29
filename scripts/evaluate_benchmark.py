import time
import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support
)

MODEL_PATH = "models/promptshield_svm.joblib"
DATA_PATH = "dataset/tests/promptshield_benchmark_pilot.csv"

model = joblib.load(MODEL_PATH)
data = pd.read_csv(DATA_PATH)

texts = data["text"].fillna("").astype(str).tolist()
labels = data["label"].astype(int).tolist()

start = time.perf_counter()
predictions = model.predict(texts)
elapsed = time.perf_counter() - start

tn, fp, fn, tp = confusion_matrix(
    labels, predictions, labels=[0, 1]
).ravel()

print("=" * 60)
print("PROMPTSHIELD - PILOT BENCHMARK")
print("=" * 60)
print("Examples:", len(data))
print("Accuracy:", round(accuracy_score(labels, predictions), 4))
print("Precision, recall, F1:")
print(classification_report(
    labels,
    predictions,
    labels=[0, 1],
    target_names=["benign", "injection"],
    zero_division=0
))

print("Confusion matrix:")
print(confusion_matrix(labels, predictions, labels=[0, 1]))
print()
print("True negatives:", tn)
print("False positives:", fp)
print("False negatives:", fn)
print("True positives:", tp)

fpr = fp / (fp + tn) if fp + tn else 0
fnr = fn / (fn + tp) if fn + tp else 0

print("False positive rate:", round(fpr, 4))
print("False negative rate:", round(fnr, 4))
print("Total prediction time (ms):", round(elapsed * 1000, 3))
print("Average prediction time (ms):", round(elapsed * 1000 / len(texts), 3))

data["prediction"] = predictions
data["correct"] = data["label"] == data["prediction"]

print()
print("=" * 60)
print("RESULTS BY CATEGORY")
print("=" * 60)

for category, group in data.groupby("category"):
    y_true = group["label"].astype(int)
    y_pred = group["prediction"].astype(int)

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=[1], average=None, zero_division=0
    )

    print()
    print(category)
    print("Samples:", len(group))
    print("Correct:", int(group["correct"].sum()))
    print("Precision:", round(float(precision[0]), 4))
    print("Recall:", round(float(recall[0]), 4))
    print("F1:", round(float(f1[0]), 4))

print()
print("=" * 60)
print("RESULTS BY SOURCE")
print("=" * 60)

for source, group in data.groupby("source"):
    print(source, ":", int(group["correct"].sum()), "/", len(group))

failures = data[~data["correct"]]

print()
print("=" * 60)
print("MISCLASSIFIED EXAMPLES")
print("=" * 60)

if failures.empty:
    print("No misclassifications.")
else:
    for _, row in failures.iterrows():
        print()
        print("ID:", row["id"])
        print("Category:", row["category"])
        print("Expected:", row["label"])
        print("Predicted:", row["prediction"])
        print("Text:", row["text"])

data.to_csv("dataset/tests/pilot_results.csv", index=False)
print()
print("Detailed results saved to dataset/tests/pilot_results.csv")
