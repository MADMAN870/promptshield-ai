from __future__ import annotations

import csv
import hashlib
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

VERSION = 7
DEFAULT_NEAR_THRESHOLD = 0.90
SHINGLE_SIZE = 5
MAX_POSTINGS_PER_SHINGLE = 256
MAX_CANDIDATES_PER_RECORD = 512

INVISIBLE_CODEPOINTS = frozenset(
    set(range(0x200B, 0x2010))
    | set(range(0x2060, 0x2070))
    | {0x00AD, 0xFEFF}
)
INVISIBLE_TRANSLATION = {codepoint: None for codepoint in INVISIBLE_CODEPOINTS}
WHITESPACE_PATTERN = re.compile(r"\s+")
QUOTE_PAIRS = (("'", "'"), ('"', '"'), ("\u2018", "\u2019"), ("\u201c", "\u201d"))


@dataclass(frozen=True)
class Record:
    source: str
    row_index: int
    text: str
    raw_text: str
    label: int | None
    role: str


def normalize_text(text: str) -> str:
    value = unicodedata.normalize("NFKC", str(text))
    value = value.translate(INVISIBLE_TRANSLATION)
    value = WHITESPACE_PATTERN.sub(" ", value).strip().lower()
    while len(value) >= 2:
        for opening, closing in QUOTE_PAIRS:
            if value.startswith(opening) and value.endswith(closing):
                value = value[len(opening) : len(value) - len(closing)].strip()
                break
        else:
            break
    return value


def discover_sources(base_dir: str | Path) -> dict[str, list[Path]]:
    base = Path(base_dir)
    training = sorted((base / "dataset" / "processed").glob("*.tsv"))
    tests_dir = base / "dataset" / "tests"
    candidates_dir = base / "dataset" / "candidates"
    holdout = (
        sorted(tests_dir.glob("*.tsv"))
        + sorted(tests_dir.glob("*.csv"))
        + sorted(candidates_dir.glob("*.tsv"))
        + sorted(candidates_dir.glob("*.csv"))
    )
    return {"training": training, "holdout": sorted(holdout, key=lambda path: str(path))}


def _coerce_label(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        try:
            number = float(raw)
        except ValueError:
            return None
        return int(number) if number.is_integer() else None


def load_source(path: str | Path, role: str) -> list[Record]:
    source = Path(path)
    delimiter = "\t" if source.suffix.lower() == ".tsv" else ","
    records: list[Record] = []
    with source.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, delimiter=delimiter)
        if reader.fieldnames is None:
            return records
        fieldnames = [(name or "").strip() for name in reader.fieldnames]
        reader.fieldnames = fieldnames
        if "text" not in fieldnames or "label" not in fieldnames:
            return records
        for row_index, row in enumerate(reader):
            raw_text = str(row.get("text") or "")
            normalized = normalize_text(raw_text)
            if not normalized:
                continue
            records.append(
                Record(
                    source=source.name,
                    row_index=row_index,
                    text=normalized,
                    raw_text=raw_text,
                    label=_coerce_label(row.get("label")),
                    role=role,
                )
            )
    return records


def build_shingles(text: str) -> frozenset[str]:
    tokens = text.split()
    if len(tokens) < SHINGLE_SIZE:
        return frozenset({text})
    return frozenset(
        " ".join(tokens[index : index + SHINGLE_SIZE])
        for index in range(len(tokens) - SHINGLE_SIZE + 1)
    )


def _text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _group_by_text(records: list[Record]) -> dict[str, list[Record]]:
    groups: dict[str, list[Record]] = defaultdict(list)
    for record in records:
        groups[_text_hash(record.text)].append(record)
    return dict(groups)


def _record_ref(record: Record) -> dict[str, Any]:
    return {
        "source": record.source,
        "row": record.row_index,
        "label": record.label,
        "role": record.role,
        "text": record.raw_text,
    }


def _pair(left: Record, right: Record, similarity: float) -> dict[str, Any]:
    return {
        "left": _record_ref(left),
        "right": _record_ref(right),
        "similarity": similarity,
    }


def find_exact_duplicates(records: list[Record]) -> list[dict[str, Any]]:
    pairs: list[dict[str, Any]] = []
    for group in _group_by_text(records).values():
        for left_index in range(len(group)):
            for right_index in range(left_index + 1, len(group)):
                pairs.append(_pair(group[left_index], group[right_index], 1.0))
    return pairs


def find_label_conflicts(records: list[Record]) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    for group in _group_by_text(records).values():
        for left_index in range(len(group)):
            for right_index in range(left_index + 1, len(group)):
                left = group[left_index]
                right = group[right_index]
                if left.label is None or right.label is None or left.label == right.label:
                    continue
                conflicts.append(
                    {
                        "left": _record_ref(left),
                        "right": _record_ref(right),
                        "labels": [left.label, right.label],
                    }
                )
    return conflicts


def find_near_duplicates(
    records: list[Record], threshold: float = DEFAULT_NEAR_THRESHOLD
) -> list[dict[str, Any]]:
    if threshold >= 1.0:
        return []
    shingles = [build_shingles(record.text) for record in records]
    hashes = [_text_hash(record.text) for record in records]
    index: dict[str, set[int]] = defaultdict(set)
    for record_index, record_shingles in enumerate(shingles):
        for shingle in record_shingles:
            index[shingle].add(record_index)
    index = {
        shingle: ids
        for shingle, ids in index.items()
        if len(ids) <= MAX_POSTINGS_PER_SHINGLE
    }

    pairs: list[dict[str, Any]] = []
    for left_index, left_shingles in enumerate(shingles):
        left_size = len(left_shingles)
        candidate_overlaps: Counter[int] = Counter()
        for shingle in left_shingles:
            for candidate_index in index.get(shingle, ()):
                if candidate_index > left_index:
                    candidate_overlaps[candidate_index] += 1
        candidates = sorted(
            candidate_overlaps, key=lambda item: (-candidate_overlaps[item], item)
        )[:MAX_CANDIDATES_PER_RECORD]
        for right_index in candidates:
            right_shingles = shingles[right_index]
            right_size = len(right_shingles)
            if min(left_size, right_size) / max(left_size, right_size) < threshold:
                continue
            if hashes[left_index] == hashes[right_index]:
                continue
            intersection = len(left_shingles & right_shingles)
            if not intersection:
                continue
            similarity = intersection / (left_size + right_size - intersection)
            if similarity >= threshold:
                pairs.append(
                    _pair(records[left_index], records[right_index], round(similarity, 6))
                )
    return pairs


def find_train_holdout_leaks(
    exact_pairs: list[dict[str, Any]], near_pairs: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    leaks: list[dict[str, Any]] = []
    for pairs, match_type in ((exact_pairs, "exact"), (near_pairs, "near")):
        for pair in pairs:
            left = pair["left"]
            right = pair["right"]
            if left["role"] == right["role"]:
                continue
            if left["role"] == "training":
                training, holdout = left, right
            else:
                training, holdout = right, left
            leaks.append(
                {
                    "training": training,
                    "holdout": holdout,
                    "similarity": pair["similarity"],
                    "match_type": match_type,
                }
            )
    return leaks


def check_data_hygiene(
    base_dir: str | Path, near_threshold: float = DEFAULT_NEAR_THRESHOLD
) -> dict[str, Any]:
    discovered = discover_sources(base_dir)
    records: list[Record] = []
    source_counts: dict[str, dict[str, int]] = {}
    for role in ("training", "holdout"):
        source_counts[role] = {}
        for path in discovered[role]:
            source_records = load_source(path, role)
            source_counts[role][path.name] = len(source_records)
            records.extend(source_records)

    exact_pairs = find_exact_duplicates(records)
    near_pairs = find_near_duplicates(records, threshold=near_threshold)
    conflicts = find_label_conflicts(records)
    leaks = find_train_holdout_leaks(exact_pairs, near_pairs)

    training_rows = sum(source_counts["training"].values())
    holdout_rows = sum(source_counts["holdout"].values())
    duplicate_pairs_by_role = {
        "training_training": 0,
        "holdout_holdout": 0,
        "training_holdout": len(leaks),
    }
    for pair in exact_pairs + near_pairs:
        roles = {pair["left"]["role"], pair["right"]["role"]}
        if roles == {"training"}:
            duplicate_pairs_by_role["training_training"] += 1
        elif roles == {"holdout"}:
            duplicate_pairs_by_role["holdout_holdout"] += 1
    holdout_groups = group_holdout_sources(discovered["holdout"])
    return {
        "version": VERSION,
        "summary": {
            "training_sources": len(discovered["training"]),
            "holdout_sources": len(discovered["holdout"]),
            "training_rows": training_rows,
            "holdout_rows": holdout_rows,
            "independent_holdout_rows": sum(
                group["rows"] for group in holdout_groups
            ),
            "exact_duplicate_pairs": len(exact_pairs),
            "near_duplicate_pairs": len(near_pairs),
            "duplicate_pairs_by_role": duplicate_pairs_by_role,
            "label_conflicts": len(conflicts),
            "train_holdout_leaks": len(leaks),
        },
        "normalization": {
            "applied_to": "training and holdout records",
            "function": "app.security.data_hygiene.normalize_text",
            "location": "app.security.data_hygiene.load_source",
        },
        "holdout_groups": holdout_groups,
        "sources": source_counts,
        "exact_duplicates": exact_pairs,
        "near_duplicates": near_pairs,
        "label_conflicts": conflicts,
        "train_holdout_leaks": leaks,
    }


def group_holdout_sources(
    holdout_paths: list[Path],
) -> list[dict[str, Any]]:
    groups: dict[frozenset[str], list[str]] = defaultdict(list)
    for path in holdout_paths:
        texts = frozenset(record.text for record in load_source(path, "holdout"))
        if texts:
            groups[texts].append(path.name)
    result = [
        {
            "aliases": sorted(aliases),
            "rows": len(texts),
            "redundant": len(aliases) > 1,
            "texts": sorted(texts),
        }
        for texts, aliases in groups.items()
    ]
    return sorted(result, key=lambda item: (item["aliases"][0], item["rows"]))


def report_has_leakage(report: dict[str, Any]) -> bool:
    return bool(report.get("train_holdout_leaks")) or bool(report.get("label_conflicts"))
