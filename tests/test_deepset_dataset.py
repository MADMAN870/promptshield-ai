import hashlib
import sys
from pathlib import Path

import pandas as pd
import pytest

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.security.data_hygiene import normalize_text
from scripts.download_deepset_dataset import RAW_PATH, SUITE_PATH, PROVENANCE_PATH
from scripts.train_model_v7 import load_deepset_rows


RAW = pd.read_csv(RAW_PATH, sep="\t")
SUITE = pd.read_csv(SUITE_PATH, sep="\t")


def test_deepset_dataset_downloaded_with_all_662_rows():
    assert RAW_PATH.is_file()
    assert len(RAW) == 662
    assert RAW["split"].value_counts().to_dict() == {"train": 546, "test": 116}
    assert RAW["source"].unique().tolist() == ["deepset/prompt-injections"]


def test_deepset_provenance_matches_file():
    import json

    provenance = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
    assert provenance["rows"] == 662
    assert provenance["sha256"] == hashlib.sha256(RAW_PATH.read_bytes()).hexdigest()


def test_independent_suite_has_direct_and_indirect_cases():
    assert SUITE_PATH.is_file()
    assert len(SUITE) == 132
    counts = SUITE["attack_type"].value_counts().to_dict()
    assert counts == {"direct": 60, "benign_control": 56, "indirect": 16}
    assert set(SUITE["source"].unique()) == {
        "deepset/prompt-injections",
        "OWASP GenAI LLM01:2026",
    }


def test_independent_suite_does_not_overlap_training_split():
    train_texts = {normalize_text(text) for text in RAW[RAW["split"] == "train"]["text"]}
    suite_texts = [normalize_text(text) for text in SUITE["text"]]
    assert not any(text in train_texts for text in suite_texts)


def test_trainer_uses_local_deepset_file(monkeypatch):
    def _fail(*args, **kwargs):
        raise AssertionError("Trainer should not call Hugging Face when the local dataset exists")

    monkeypatch.setattr("scripts.train_model_v7.load_dataset", _fail)
    rows = load_deepset_rows()
    assert len(rows["train"]["text"]) == 546
    assert len(rows["test"]["text"]) == 116
