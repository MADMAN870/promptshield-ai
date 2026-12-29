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
    sep="\t"
)

multilingual = pd.read_csv(
    "dataset/processed/multilingual_training_v2.tsv",
    sep="\t"
)

adversarial = pd.read_csv(
    "dataset/processed/adversarial_training_v1.tsv",
    sep="\t"
)

X_train = (
    list(X_train)
    + extra["text"].tolist()
    + multilingual["text"].tolist()
    + adversarial["text"].tolist()
)

y_train = (
    list(y_train)
    + extra["label"].tolist()
    + multilingual["label"].tolist()
    + adversarial["label"].tolist()
)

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

print("Training PromptShield adversarial candidate...")
print("Original training samples:", len(dataset["train"]))
print("Extra samples:", len(extra))
print("Multilingual samples:", len(multilingual))
print("Adversarial samples:", len(adversarial))
print("Total training samples:", len(X_train))
print("Validation samples:", len(X_val))

model.fit(X_train, y_train)

predictions = model.predict(X_val)

print("\nValidation accuracy:", accuracy_score(y_val, predictions))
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

model_path = "models/promptshield_svm_adversarial_v1.joblib"
joblib.dump(model, model_path)

metadata = {
    "model": "PromptShield adversarial v1",
    "algorithm": "Word + Character TF-IDF + Linear SVM",
    "original_training_samples": len(dataset["train"]),
    "extra_training_samples": len(extra),
    "multilingual_training_samples": len(multilingual),
    "adversarial_training_samples": len(adversarial),
    "total_training_samples": len(X_train),
    "validation_samples": len(X_val),
    "labels": {"0": "benign", "1": "injection"},
    "status": "experimental_candidate"
}

Path("models/metadata_adversarial_v1.json").write_text(
    json.dumps(metadata, indent=4)
)

print("\nCandidate saved:", model_path)
print("Frozen v2 model was not modified.")
