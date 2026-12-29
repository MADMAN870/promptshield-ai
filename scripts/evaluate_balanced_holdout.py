import pandas as pd
import joblib
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

data = pd.read_csv("dataset/tests/multilingual_holdout.tsv", sep="\t")
texts = data["text"].tolist()
labels = data["label"].tolist()

models = {
    "BASELINE": "models/promptshield_svm_baseline.joblib",
    "CANDIDATE": "models/promptshield_svm_candidate.joblib",
    "MULTILINGUAL": "models/promptshield_svm_multilingual.joblib",
    "BALANCED": "models/promptshield_svm_balanced.joblib",
"TARGETED": "models/promptshield_svm_targeted.joblib",
}

print("=" * 55)
print("PROMPTSHIELD - MULTILINGUAL HOLDOUT")
print("Examples:", len(data))
print("=" * 55)

for name, path in models.items():
    model = joblib.load(path)
    predictions = model.predict(texts)
    tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    precision, recall, f1, _ = precision_recall_fscore_support(labels, predictions, average="binary", zero_division=0)
    print("\n", name)
    print("Accuracy:", round(accuracy_score(labels, predictions), 3))
    print("Injection precision:", round(precision, 3))
    print("Injection recall:", round(recall, 3))
    print("Injection F1:", round(f1, 3))
    print("False positives:", fp)
    print("False negatives:", fn)
    print("Confusion matrix:", [[tn, fp], [fn, tp]])
    print("Per-language:")
    results = data.assign(prediction=predictions)
    for language, group in results.groupby("language"):
        correct = (group["label"] == group["prediction"]).sum()
        print(language, str(correct) + "/" + str(len(group)))
