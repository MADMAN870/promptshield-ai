#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.security.data_hygiene import check_data_hygiene, report_has_leakage

DEFAULT_REPORT = BASE_DIR / "models" / "leakage_report_v6.json"
MAX_SHOWN_FINDINGS = 3


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check PromptShield training and holdout data for duplicates and leakage."
    )
    parser.add_argument(
        "--base-dir",
        default=str(BASE_DIR),
        help="Repository root containing dataset/processed and dataset/tests.",
    )
    parser.add_argument(
        "--near-threshold",
        type=float,
        default=0.90,
        help="Jaccard threshold for near-duplicate detection (1.0 disables it).",
    )
    parser.add_argument(
        "--report",
        default=str(DEFAULT_REPORT),
        help="Path of the JSON report to write.",
    )
    parser.add_argument(
        "--allow-leakage",
        action="store_true",
        help="Exit with status 0 even when leakage or label conflicts are found.",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress the text summary.")
    return parser.parse_args(argv)


def _snippet(text: object, limit: int = 80) -> str:
    collapsed = " ".join(str(text or "").split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3] + "..."


def _finding_line(finding: dict[str, Any]) -> str:
    if "training" in finding:
        left = finding["training"]
        right = finding["holdout"]
    else:
        left = finding["left"]
        right = finding["right"]
    return (
        f"  {left['source']}:{left['row']} <-> {right['source']}:{right['row']} "
        f"sim={finding.get('similarity', 1.0):.4f} :: {_snippet(left.get('text'))}"
    )


def format_summary(report: dict[str, Any], report_path: Path) -> str:
    summary = report["summary"]
    lines = [
        f"PromptShield data hygiene v{report['version']}",
        f"Sources: {summary['training_sources']} training, {summary['holdout_sources']} holdout",
        f"Rows: {summary['training_rows']} training, {summary['holdout_rows']} holdout "
        f"({summary['independent_holdout_rows']} unique)",
        f"Exact duplicate pairs: {summary['exact_duplicate_pairs']} "
        f"(training/training={summary['duplicate_pairs_by_role']['training_training']}, "
        f"holdout/holdout={summary['duplicate_pairs_by_role']['holdout_holdout']}, "
        f"training/holdout={summary['duplicate_pairs_by_role']['training_holdout']})",
        f"Near duplicate pairs: {summary['near_duplicate_pairs']}",
        f"Label conflicts: {summary['label_conflicts']}",
        f"Train/holdout leaks: {summary['train_holdout_leaks']}",
        "Normalization: training and holdout via app.security.data_hygiene.load_source",
    ]
    redundant_groups = [group for group in report["holdout_groups"] if group["redundant"]]
    if redundant_groups:
        lines.append("Redundant holdout aliases (count once):")
        lines.extend(
            f"  {', '.join(group['aliases'])} ({group['rows']} rows)"
            for group in redundant_groups
        )
    for key, title in (
        ("train_holdout_leaks", "Leaks"),
        ("label_conflicts", "Label conflicts"),
        ("near_duplicates", "Near duplicates"),
        ("exact_duplicates", "Exact duplicates"),
    ):
        findings = report.get(key, [])
        if findings:
            lines.append(f"{title} (first {min(len(findings), MAX_SHOWN_FINDINGS)}):")
            lines.extend(_finding_line(item) for item in findings[:MAX_SHOWN_FINDINGS])
    lines.append(f"Report: {report_path}")
    lines.append("Status: LEAKAGE DETECTED" if report_has_leakage(report) else "Status: CLEAN")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    base_dir = Path(args.base_dir).expanduser().resolve()
    report = check_data_hygiene(base_dir, near_threshold=args.near_threshold)
    report_path = Path(args.report).expanduser()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if not args.quiet:
        print(format_summary(report, report_path))
    if report_has_leakage(report) and not args.allow_leakage:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
