from pathlib import Path
import json
import joblib
import pandas as pd

from datasets import load_dataset
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

dataset = load_dataset("deepset/prompt-injections")

X = dataset["train"]["text"]
y = dataset["train"]["label"]

X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

extra = pd.read_csv(
    "dataset/processed/extra_training.tsv",
    sep="	"
)

multilingual = pd.read_csv("dataset/processed/multilingual_training.tsv", sep=chr(9))

X_train = list(X_train) + extra["text"].tolist() + multilingual["text"].tolist()
y_train = list(y_train) + extra["label"].tolist() + multilingual["label"].tolist()

features = FeatureUnion([
    ("word", TfidfVectorizer(
        lowercase=True,
        strip_accents="unicode",
        ngram_range=(1, 2),
        sublinear_tf=True,
        max_features=20000
    )),
    ("char", TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        sublinear_tf=True,
        max_features=50000,
        min_df=2
    ))
])

model = Pipeline([
    ("features", features),
    ("classifier", LinearSVC(
        class_weight="balanced",
        random_state=42
    ))
])

print("Training with original and additional examples...")
print("Training samples:", len(X_train))
print("Validation samples:", len(X_val))

model.fit(X_train, y_train)

predictions = model.predict(X_val)

print()
print("Validation accuracy:", accuracy_score(y_val, predictions))
print()
print(classification_report(
    y_val,
    predictions,
    labels=[0, 1],
    target_names=["benign", "injection"],
    zero_division=0
))

print("Confusion matrix:")
print(confusion_matrix(y_val, predictions, labels=[0, 1]))

Path("models").mkdir(exist_ok=True)
joblib.dump(model, "models/promptshield_svm_balanced.joblib")

metadata = {
    "algorithm": "Word + Character TF-IDF + Linear SVM",
    "dataset": "deepset/prompt-injections + synthetic + balanced multilingual examples",
    "original_training_samples": len(dataset["train"]),
    "synthetic_training_samples": len(extra),
    "multilingual_training_samples": len(multilingual),
    "validation_samples": len(X_val),
    "labels": {"0": "benign", "1": "injection"}
}

Path("models/metadata_balanced.json").write_text(
    json.dumps(metadata, indent=4)
)

print()
print("Improved model saved successfully.")
