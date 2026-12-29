from pathlib import Path
import json
import joblib
import pandas as pd
import unicodedata

from datasets import load_dataset
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

def normalize_text(text: str) -> str:
    if not isinstance(text, str):
        return ""
    # Unicode NFKC normalization
    text = unicodedata.normalize("NFKC", text)
    # Strip zero-width chars
    for zw in ["\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"]:
        text = text.replace(zw, "")
    return text

print("Loading base dataset...")
dataset = load_dataset("deepset/prompt-injections")

X_raw = dataset["train"]["text"]
y_raw = dataset["train"]["label"]

X_train, X_val, y_train, y_val = train_test_split(
    X_raw,
    y_raw,
    test_size=0.2,
    random_state=42,
    stratify=y_raw
)

extra = pd.read_csv("dataset/processed/extra_training.tsv", sep="\t")
multilingual = pd.read_csv("dataset/processed/multilingual_training_v2.tsv", sep="\t")
adv_v1 = pd.read_csv("dataset/processed/adversarial_training_v1.tsv", sep="\t")
adv_v2 = pd.read_csv("dataset/processed/adversarial_training_v2.tsv", sep="\t")
adv_v3 = pd.read_csv("dataset/processed/adversarial_training_v3.tsv", sep="\t")

combined_texts = (
    list(X_train)
    + extra["text"].tolist()
    + multilingual["text"].tolist()
    + adv_v1["text"].tolist()
    + adv_v2["text"].tolist()
    + adv_v3["text"].tolist()
)

combined_labels = (
    list(y_train)
    + extra["label"].tolist()
    + multilingual["label"].tolist()
    + adv_v1["label"].tolist()
    + adv_v2["label"].tolist()
    + adv_v3["label"].tolist()
)

# Normalize all texts
X_train_norm = [normalize_text(t) for t in combined_texts]
y_train_arr = list(combined_labels)

X_val_norm = [normalize_text(t) for t in X_val]

features = FeatureUnion([
    ("word", TfidfVectorizer(
        lowercase=True,
        strip_accents="unicode",
        ngram_range=(1, 2),
        sublinear_tf=True,
        max_features=25000
    )),
    ("char", TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        sublinear_tf=True,
        max_features=60000,
        min_df=2
    ))
])

model = Pipeline([
    ("features", features),
    ("classifier", LinearSVC(
        class_weight="balanced",
        random_state=42,
        C=1.0
    ))
])

print(f"Total training samples: {len(X_train_norm)}")
print(f"Validation samples: {len(X_val_norm)}")

model.fit(X_train_norm, y_train_arr)

predictions = model.predict(X_val_norm)
print("\nValidation accuracy:", accuracy_score(y_val, predictions))
print(classification_report(y_val, predictions, labels=[0, 1], target_names=["benign", "injection"], zero_division=0))

Path("models/frozen").mkdir(parents=True, exist_ok=True)
output_path = "models/frozen/promptshield_svm_v3.joblib"
joblib.dump(model, output_path)
# Also copy to models/promptshield_svm_v3.joblib
joblib.dump(model, "models/promptshield_svm_v3.joblib")

metadata = {
    "version": "promptshield-v3",
    "algorithm": "Word + Multi-language Char TF-IDF + Linear SVM with heuristic sigmoid score scaling (v3; not fitted calibration)",
    "dataset": "deepset/prompt-injections + extra + multilingual_v2 + adversarial_v1_v2_v3",
    "total_training_samples": len(X_train_norm),
    "features": {
        "word_ngram": "(1, 2)",
        "char_ngram": "(3, 5)",
        "word_max_features": 25000,
        "char_max_features": 60000
    },
    "labels": {"0": "benign", "1": "injection"}
}

Path("models/metadata_v3.json").write_text(json.dumps(metadata, indent=4))
print(f"Saved model to {output_path} and metadata to models/metadata_v3.json")
