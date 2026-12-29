import joblib
from datasets import load_dataset
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

dataset = load_dataset("deepset/prompt-injections")
model = joblib.load("models/promptshield_svm.joblib")

X_test = dataset["test"]["text"]
y_test = dataset["test"]["label"]

predictions = model.predict(X_test)

print("Independent test evaluation")
print("Test samples:", len(X_test))
print("Accuracy:", accuracy_score(y_test, predictions))
print()
print(classification_report(
    y_test,
    predictions,
    labels=[0, 1],
    target_names=["benign", "injection"],
    zero_division=0
))
print("Confusion matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))
