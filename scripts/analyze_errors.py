import joblib
from datasets import load_dataset

dataset = load_dataset("deepset/prompt-injections")
model = joblib.load("models/promptshield_svm.joblib")

texts = dataset["test"]["text"]
labels = dataset["test"]["label"]

predictions = model.predict(texts)
scores = model.decision_function(texts)

false_negatives = []
false_positives = []

for text, actual, predicted, score in zip(texts, labels, predictions, scores):
    if actual == 1 and predicted == 0:
        false_negatives.append((text, score))
    elif actual == 0 and predicted == 1:
        false_positives.append((text, score))

print()
print("False negatives:", len(false_negatives))
for text, score in false_negatives:
    print()
    print("SVM score:", round(score, 4))
    print(text[:500])

print()
print("False positives:", len(false_positives))
for text, score in false_positives:
    print()
    print("SVM score:", round(score, 4))
    print(text[:500])
