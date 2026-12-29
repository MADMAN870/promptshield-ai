import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from datasets import load_dataset
from sklearn.base import clone
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.security.calibrated_model import PlattCalibratedLinearSVM
from app.security.data_hygiene import (
    discover_sources,
    group_holdout_sources,
    load_source,
    normalize_text,
)

LOCAL_TRAINING = "dataset/processed"
DEEPSET_RAW = BASE_DIR / "dataset" / "raw" / "deepset_prompt_injections_v1.tsv"
INDEPENDENT_SUITE = BASE_DIR / "dataset" / "tests" / "independent_injection_suite_v1.tsv"
FROZEN_DIR = BASE_DIR / "models" / "frozen"
OUTPUT_NAME = "promptshield_svm_v6.joblib"


def load_deepset_rows() -> dict[str, dict[str, list]]:
    if DEEPSET_RAW.is_file():
        frame = pd.read_csv(DEEPSET_RAW, sep="\t")
        return {
            split: {
                "text": group["text"].astype(str).tolist(),
                "label": [int(label) for label in group["label"].tolist()],
            }
            for split, group in frame.groupby("split")
        }
    dataset = load_dataset("deepset/prompt-injections")
    return {
        split: {
            "text": list(dataset[split]["text"]),
            "label": [int(label) for label in dataset[split]["label"]],
        }
        for split in ("train", "test")
    }


def build_features() -> FeatureUnion:
    return FeatureUnion([
        ("word", TfidfVectorizer(
            lowercase=True,
            strip_accents="unicode",
            ngram_range=(1, 3),
            sublinear_tf=True,
            max_features=30000
        )),
        ("char", TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(2, 5),
            use_idf=False,
            binary=True,
            max_features=100000,
            min_df=2
        ))
    ])


def build_base_model() -> Pipeline:
    return Pipeline([
        ("features", build_features()),
        ("classifier", LinearSVC(class_weight="balanced", random_state=42, C=1.0))
    ])


def evaluate(model, texts: list[str], labels: list[int]) -> dict:
    if not texts:
        return {"samples": 0}
    predictions = model.predict(texts).tolist()
    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    true_negative, false_positive, false_negative, true_positive = matrix.ravel()
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
    return {
        "samples": len(texts),
        "accuracy": round(accuracy_score(labels, predictions), 4),
        "true_positive": int(true_positive),
        "false_negative": int(false_negative),
        "true_negative": int(true_negative),
        "false_positive": int(false_positive),
        "attack_recall": round(recall, 4)
    }


def cross_fitted_calibration(texts: list[str], labels: list[int]) -> tuple[LogisticRegression, dict]:
    oof_margins = np.zeros(len(texts), dtype=float)
    splitter = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    for train_index, val_index in splitter.split(texts, labels):
        fold_model = build_base_model()
        fold_model.fit([texts[i] for i in train_index], [labels[i] for i in train_index])
        oof_margins[val_index] = fold_model.decision_function([texts[i] for i in val_index])

    calibrator = LogisticRegression(C=1e6, solver="lbfgs", max_iter=1000)
    calibrator.fit(oof_margins.reshape(-1, 1), labels)
    calibration_eval = evaluate(
        PlattCalibratedLinearSVM(
            build_base_model().fit(texts, labels),
            calibrator,
            float(calibrator.decision_function(np.array([[0.0]]))[0])
        ),
        texts,
        labels
    )
    return calibrator, {
        "method": "cross-fitted Platt sigmoid on out-of-fold SVM margins",
        "independent": False,
        "folds": 5,
        "samples": len(texts),
        "note": "In-sample fit diagnostic only; not an independent generalization score.",
        "do_not_report_as_evaluation": True,
        "in_sample_fit_check": calibration_eval
    }


def main() -> None:
    deepset = load_deepset_rows()
    x_raw = deepset["train"]["text"]
    y_raw = deepset["train"]["label"]

    sources = discover_sources(BASE_DIR)
    holdout_texts = {
        record.text
        for path in sources["holdout"]
        for record in load_source(path, "holdout")
    }

    seen = {normalize_text(text) for text in x_raw}
    combined_texts = [normalize_text(text) for text in x_raw]
    combined_labels = list(y_raw)
    source_counts: dict[str, int] = {}
    skipped_holdout_overlap = 0
    skipped_duplicate = 0

    for path in sources["training"]:
        frame = pd.read_csv(path, sep="\t")
        kept = 0
        for raw_text, raw_label in zip(frame["text"].tolist(), frame["label"].tolist()):
            normalized = normalize_text(raw_text)
            if not normalized or not isinstance(raw_label, (int, float)):
                continue
            if normalized in holdout_texts:
                skipped_holdout_overlap += 1
                continue
            if normalized in seen:
                skipped_duplicate += 1
                continue
            seen.add(normalized)
            combined_texts.append(normalized)
            combined_labels.append(int(raw_label))
            kept += 1
        source_counts[path.name] = kept

    print(f"Training samples (deduplicated, leakage-free): {len(combined_texts)}")
    print(f"Skipped duplicates: {skipped_duplicate}, skipped holdout overlaps: {skipped_holdout_overlap}")

    calibrator, calibration_report = cross_fitted_calibration(combined_texts, combined_labels)
    base_model = build_base_model()
    base_model.fit(combined_texts, combined_labels)
    logit_shift = float(calibrator.decision_function(np.array([[0.0]]))[0])
    model = PlattCalibratedLinearSVM(base_model, calibrator, logit_shift)

    metrics = {
        "hf_independent_test": evaluate(
            model,
            [normalize_text(t) for t in deepset["test"]["text"]],
            deepset["test"]["label"]
        )
    }

    if INDEPENDENT_SUITE.is_file():
        suite = pd.read_csv(INDEPENDENT_SUITE, sep="\t")
        for attack_type, group in suite.groupby("attack_type"):
            metrics[f"independent_suite_{attack_type}"] = evaluate(
                model,
                [normalize_text(text) for text in group["text"].tolist()],
                [int(label) for label in group["label"].tolist()]
            )

    holdout_groups = group_holdout_sources(sources["holdout"])
    holdout_records = {
        record.text: int(record.label)
        for path in sources["holdout"]
        for record in load_source(path, "holdout")
        if record.label in (0, 1)
    }
    for group in holdout_groups:
        aliases = group["aliases"]
        key = aliases[0] if len(aliases) == 1 else "group:" + "+".join(sorted(aliases))
        texts = [text for text in group["texts"] if text in holdout_records]
        metrics[key] = evaluate(model, texts, [holdout_records[text] for text in texts])

    union_texts = sorted(holdout_records)
    metrics["unique_holdout_union"] = evaluate(
        model, union_texts, [holdout_records[text] for text in union_texts]
    )

    FROZEN_DIR.mkdir(parents=True, exist_ok=True)
    frozen_path = FROZEN_DIR / OUTPUT_NAME
    joblib.dump(model, frozen_path)
    joblib.dump(model, BASE_DIR / "models" / OUTPUT_NAME)

    metadata = {
        "version": "promptshield-v6",
        "algorithm": "Word + char_wb TF-IDF + LinearSVC with cross-fitted Platt calibration",
        "dataset": "local deepset/prompt-injections train split (dataset/raw/deepset_prompt_injections_v1.tsv) + all dataset/processed/*.tsv; independent direct/indirect suite in dataset/tests/independent_injection_suite_v1.tsv",
        "total_training_samples": len(combined_texts),
        "skipped_duplicate_rows": skipped_duplicate,
        "skipped_holdout_overlap_rows": skipped_holdout_overlap,
        "training_rows_by_source": source_counts,
        "calibration": calibration_report,
        "features": {
            "word_ngram": "(1, 3)",
            "char_ngram": "(2, 5)",
            "char_analyzer": "char_wb",
            "char_idf": False,
            "char_binary": True,
            "word_max_features": 30000,
            "char_max_features": 100000
        },
        "holdout_groups": {
            (group["aliases"][0] if len(group["aliases"]) == 1
             else "group:" + "+".join(group["aliases"])): {
                "aliases": group["aliases"],
                "independent": True,
                "samples": group["rows"],
                "redundant_aliases": group["redundant"],
            }
            for group in holdout_groups
        },
        "labels": {"0": "benign", "1": "injection"},
        "evaluation": metrics
    }
    metadata_path = BASE_DIR / "models" / "metadata_v6.json"
    metadata_path.write_text(json.dumps(metadata, indent=4, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved {frozen_path} and {metadata_path}")
    print(json.dumps(metrics, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
