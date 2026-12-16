"""Evaluate the held-out diversity benchmark without touching primary reports.

Usage:
    python3 -m evaluation.evaluate_diversity --dataset data/diversity \
        --reports reports/diversity
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from detector.parser import load_scenario
from detector.scoring import DEFAULT_THRESHOLDS, analyze_bundle, load_allowlist
from evaluation.metrics import metrics


def _scenario_dirs(dataset: Path) -> list[Path]:
    return sorted(
        path
        for path in dataset.iterdir()
        if path.is_dir() and (path / "ground_truth.json").exists()
    )


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _fmt(value: float) -> str:
    return f"{value:.3f}"


def evaluate(dataset: Path, reports: Path) -> dict[str, Any]:
    allowlist = load_allowlist()
    results: list[dict[str, Any]] = []
    families: dict[str, list[dict[str, Any]]] = defaultdict(list)
    shapes: Counter[tuple[int, int, int]] = Counter()
    consumer_classes: Counter[str] = Counter()
    creator_sids: Counter[str] = Counter()
    activation_users: Counter[str] = Counter()
    event_namespaces: Counter[str] = Counter()
    provenance: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    process_scenarios = 0
    missing_5861 = 0
    multi_5861 = 0
    event_only = 0
    multi_consumer = 0
    multi_chain = 0
    orphan_filter = 0
    orphan_consumer = 0
    missing_binding = 0
    dangling_binding = 0

    for directory in _scenario_dirs(dataset):
        bundle = load_scenario(directory)
        result = analyze_bundle(bundle, allowlist=allowlist)
        truth = bundle["ground_truth"]
        family = truth.get("family", "unknown")
        result["family"] = family
        result["provenance"] = truth.get("provenance", "unknown")
        results.append(result)
        families[family].append(result)

        repo = bundle["repository"]
        filters = repo.get("filters", [])
        consumers = repo.get("consumers", [])
        bindings = repo.get("bindings", [])
        shapes[(len(filters), len(consumers), len(bindings))] += 1
        consumer_classes.update(item.get("class", "") for item in consumers)
        creator_sids.update(
            str(item.get("creator_sid") or "")
            for item in consumers + filters
            if item.get("creator_sid")
        )
        event_namespaces.update(
            str(item.get("event_namespace") or "") for item in filters
        )
        provenance[result["provenance"]] += 1
        hosts[str(repo.get("host", {}).get("hostname") or "")] += 1
        activation_users.update(
            str(event.get("User") or "")
            for event in bundle["events"]
            if int(event.get("EventId") or event.get("Id") or 0) == 5861
        )
        if bundle["processes"]:
            process_scenarios += 1
        if not bundle["events"]:
            missing_5861 += 1
        if len(bundle["events"]) > 1:
            multi_5861 += 1
        if not filters and not consumers and bundle["events"]:
            event_only += 1
        if len(filters) >= 1 and len(consumers) > len(filters):
            multi_consumer += 1
        if len(filters) > 1:
            multi_chain += 1
        if filters and not consumers:
            orphan_filter += 1
        if consumers and not filters:
            orphan_consumer += 1
        if filters and consumers and not bindings:
            missing_binding += 1
        if bindings and (not filters or not consumers):
            dangling_binding += 1

    labels = [item["label"] for item in results]
    strict_pred = [1 if item["verdict"] == "malicious" else 0 for item in results]
    triage_pred = [1 if item["verdict"] in {"malicious", "suspicious"} else 0 for item in results]
    strict = metrics(labels, strict_pred)
    triage = metrics(labels, triage_pred)

    family_summary: dict[str, dict[str, Any]] = {}
    for family, items in sorted(families.items()):
        f_labels = [item["label"] for item in items]
        f_strict = [1 if item["verdict"] == "malicious" else 0 for item in items]
        f_triage = [1 if item["verdict"] in {"malicious", "suspicious"} else 0 for item in items]
        family_summary[family] = {
            "scenarios": len(items),
            "malicious": f_labels.count(1),
            "benign": f_labels.count(0),
            "strict": metrics(f_labels, f_strict),
            "triage": metrics(f_labels, f_triage),
        }

    strict_fns = [
        {"scenario_id": item["scenario_id"], "score": item["score"], "family": item["family"]}
        for item in results
        if item["label"] == 1 and item["verdict"] != "malicious"
    ]
    triage_fps = [
        {"scenario_id": item["scenario_id"], "score": item["score"], "family": item["family"]}
        for item in results
        if item["label"] == 0 and item["verdict"] in {"malicious", "suspicious"}
    ]

    coverage = {
        "object_shapes": {str(key): value for key, value in sorted(shapes.items())},
        "consumer_classes": dict(sorted(consumer_classes.items())),
        "creator_sids": dict(sorted(creator_sids.items())),
        "activation_users": dict(sorted(activation_users.items())),
        "event_namespaces": dict(sorted(event_namespaces.items())),
        "hosts": dict(sorted(hosts.items())),
        "provenance": dict(sorted(provenance.items())),
        "process_telemetry_scenarios": process_scenarios,
        "missing_5861_scenarios": missing_5861,
        "multiple_5861_scenarios": multi_5861,
        "event_only_scenarios": event_only,
        "multi_consumer_scenarios": multi_consumer,
        "multi_chain_scenarios": multi_chain,
        "orphan_filter_scenarios": orphan_filter,
        "orphan_consumer_scenarios": orphan_consumer,
        "missing_binding_scenarios": missing_binding,
        "dangling_binding_scenarios": dangling_binding,
    }

    report = {
        "dataset": str(dataset),
        "held_out": True,
        "thresholds": DEFAULT_THRESHOLDS,
        "summary": {
            "scenarios": len(results),
            "benign": labels.count(0),
            "malicious": labels.count(1),
        },
        "metrics": {"strict": strict, "triage": triage},
        "strict_false_negatives": strict_fns,
        "triage_false_positives": triage_fps,
        "families": family_summary,
        "coverage": coverage,
        "results": results,
    }

    reports.mkdir(parents=True, exist_ok=True)
    _write_json(reports / "metrics.json", report)
    with (reports / "per_scenario.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["scenario_id", "label", "family", "score", "verdict", "correct"])
        for item in results:
            writer.writerow(
                [
                    item["scenario_id"],
                    item["label"],
                    item["family"],
                    item["score"],
                    item["verdict"],
                    int(item["verdict"] == ("malicious" if item["label"] == 1 else "benign")),
                ]
            )

    lines = [
        "# Held-out diversity benchmark - detector report",
        "",
        f"- Dataset: `{dataset}`",
        f"- Scenarios: {len(results)} ({labels.count(0)} benign / {labels.count(1)} malicious)",
        "- Held out from rule/weight/allow-list tuning; do not tune on these cases.",
        "",
        "## Metrics",
        "",
        "| Operating point | TP | FP | TN | FN | Precision | Recall | F1 | FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, value in (("strict (malicious only)", strict), ("triage (suspicious+malicious)", triage)):
        lines.append(
            f"| {name} | {value['tp']} | {value['fp']} | {value['tn']} | {value['fn']} | "
            f"{_fmt(value['precision'])} | {_fmt(value['recall'])} | {_fmt(value['f1'])} | "
            f"{_fmt(value['fpr'])} |"
        )
    lines += ["", "## Strict false negatives", ""]
    if strict_fns:
        for item in strict_fns:
            lines.append(f"- `{item['scenario_id']}`: score {item['score']} ({item['family']})")
    else:
        lines.append("- None")
    lines += ["", "## Triage false positives", ""]
    if triage_fps:
        for item in triage_fps:
            lines.append(f"- `{item['scenario_id']}`: score {item['score']} ({item['family']})")
    else:
        lines.append("- None")
    lines += ["", "## Coverage", "", "| Dimension | Value |", "|---|---|"]
    lines.append(f"| Object shapes sorted `(filters, consumers, bindings)` | {coverage['object_shapes']} |")
    lines.append(f"| Consumer classes | {coverage['consumer_classes']} |")
    lines.append(f"| Creator SIDs | {len(coverage['creator_sids'])} distinct |")
    lines.append(f"| Activation users | {len(coverage['activation_users'])} distinct |")
    lines.append(f"| Event namespaces | {coverage['event_namespaces']} |")
    lines.append(f"| Hosts | {coverage['hosts']} |")
    lines.append(f"| Provenance | {coverage['provenance']} |")
    lines.append(f"| Process telemetry | {coverage['process_telemetry_scenarios']} scenarios |")
    lines.append(f"| Missing 5861 | {coverage['missing_5861_scenarios']} scenarios |")
    lines.append(f"| Multiple 5861 | {coverage['multiple_5861_scenarios']} scenarios |")
    lines.append(f"| Event-only fallback | {coverage['event_only_scenarios']} scenarios |")
    lines.append(f"| Multi-consumer | {coverage['multi_consumer_scenarios']} scenarios |")
    lines.append(f"| Multi-chain | {coverage['multi_chain_scenarios']} scenarios |")
    lines.append(f"| Orphan filter / consumer | {coverage['orphan_filter_scenarios']} / {coverage['orphan_consumer_scenarios']} scenarios |")
    lines.append(f"| Missing binding / dangling | {coverage['missing_binding_scenarios']} / {coverage['dangling_binding_scenarios']} scenarios |")
    (reports / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("data/diversity"))
    parser.add_argument("--reports", type=Path, default=Path("reports/diversity"))
    args = parser.parse_args(argv)
    report = evaluate(args.dataset, args.reports)
    print(
        f"diversity: {report['summary']['scenarios']} scenarios "
        f"({report['summary']['benign']} benign / {report['summary']['malicious']} malicious)"
    )
    print("strict:", report["metrics"]["strict"])
    print("triage:", report["metrics"]["triage"])
    print(f"report -> {args.reports}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
