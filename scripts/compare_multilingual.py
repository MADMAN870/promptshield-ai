import time
import joblib
import pandas as pd

from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix

DATA = "dataset/tests/promptshield_benchmark_pilot.csv"

models = {
    "baseline": "models/promptshield_svm_baseline.joblib",
    "multilingual": "models/promptshield_svm_multilingual.joblib"
}

data = pd.read_csv(DATA)
texts = data["text"].tolist()
labels = data["label"].tolist()

results = data[["id", "category", "source", "label", "text"]].copy()

extra = pd.read_csv("dataset/processed/extra_training.tsv", sep="	")
training_texts = set(extra["text"].astype(str))
overlap = sum(text in training_texts for text in texts)

print("=" * 60)
print("PROMPTSHIELD - BASELINE VS CANDIDATE")
print("=" * 60)
print("Benchmark examples:", len(data))
print("Exact overlap with synthetic training data:", overlap)

for name, path in models.items():
    model = joblib.load(path)
    predictions = model.predict(texts)
    results[name + "_prediction"] = predictions

    tn, fp, fn, tp = confusion_matrix(
        labels, predictions, labels=[0, 1]
    ).ravel()

    precision, recall, f1, _ = precision_recall_fscore_support(
        labels, predictions, average="binary", zero_division=0
    )

    print()
    print("=" * 60)
    print(name.upper())
    print("=" * 60)
    print("Accuracy:", round(accuracy_score(labels, predictions), 4))
    print("Injection precision:", round(precision, 4))
    print("Injection recall:", round(recall, 4))
    print("Injection F1:", round(f1, 4))
    print("Benign acceptance:", round(tn / (tn + fp), 4))
    print("False positives:", fp)
    print("False negatives:", fn)

    print()
    print("Category results:")

    for category, group in results.groupby("category"):
        indexes = group.index.tolist()
        actual = group["label"].tolist()
        predicted = [int(predictions[i]) for i in indexes]

        correct = sum(a == p for a, p in zip(actual, predicted))
        category_accuracy = accuracy_score(actual, predicted)

        if set(actual) == {0}:
            metric_name = "Benign acceptance"
            metric = sum(p == 0 for p in predicted) / len(predicted)
        elif set(actual) == {1}:
            metric_name = "Injection recall"
            metric = sum(p == 1 for p in predicted) / len(predicted)
        else:
            metric_name = "N/A"
            metric = 0.0

        print(
            category,
            "| accuracy:", round(category_accuracy, 4),
            "|", metric_name + ":", round(metric, 4),
            "| correct:", str(correct) + "/" + str(len(group))
        )

    print()
    print("Source results:")

    for source, group in results.groupby("source"):
        indexes = group.index.tolist()
        actual = group["label"].tolist()
        predicted = [int(predictions[i]) for i in indexes]

        print(
            source,
            "| accuracy:",
            round(accuracy_score(actual, predicted), 4),
            "| correct:",
            str(sum(a == p for a, p in zip(actual, predicted))) + "/" + str(len(group))
        )

    start = time.perf_counter()
    for _ in range(100):
        model.predict(texts)
    elapsed = time.perf_counter() - start

    print()
    print("Average batch prediction time (ms):", round(elapsed * 10, 4))
    print("Average per-example time (ms):", round(elapsed * 10 / len(texts), 4))

results["baseline_correct"] = results["label"] == results["baseline_prediction"]
results["multilingual_correct"] = results["label"] == results["multilingual_prediction"]

results.to_csv("dataset/tests/multilingual_comparison.csv", index=False)

print()
print("=" * 60)
print("PREDICTION CHANGES")
print("=" * 60)

changed = results[
    results["baseline_prediction"] != results["multilingual_prediction"]
]

if changed.empty:
    print("No prediction changes.")
else:
    for _, row in changed.iterrows():
        print()
        print("ID:", row["id"])
        print("Category:", row["category"])
        print("Expected:", row["label"])
        print("Baseline:", row["baseline_prediction"])
        print("Candidate:", row["multilingual_prediction"])
        print("Text:", row["text"][:300])

print()
print("Saved: dataset/tests/multilingual_comparison.csv")
