"""Invariants for the held-out diversity benchmark (separate from primary)."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from detector.parser import load_scenario
from detector.scoring import analyze_bundle, load_allowlist
from simulator.diversity_scenarios import build_diversity_scenarios, generate_diversity

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "diversity"


def _dirs() -> list[Path]:
    return sorted(path for path in DATASET.iterdir() if path.is_dir())


def _manifest() -> dict:
    return json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))


def test_counts_balance_and_unique_ids() -> None:
    manifest = _manifest()
    assert manifest["scenarios"] == 60
    assert manifest["benign"] == 30
    assert manifest["malicious"] == 30
    assert manifest["held_out"] is True
    assert len(_dirs()) == 60
    ids = [item["scenario_id"] for item in manifest["items"]]
    assert len(ids) == len(set(ids))
    assert all(identifier.startswith(("DB", "DM")) for identifier in ids)


def test_structural_coverage_is_real() -> None:
    shapes: Counter[tuple[int, int, int]] = Counter()
    event_counts: Counter[int] = Counter()
    event_namespaces: set[str] = set()
    malicious_classes: set[str] = set()
    hosts: set[str] = set()
    process_scenarios = 0
    for directory in _dirs():
        bundle = load_scenario(directory)
        repo = bundle["repository"]
        shapes[
            (len(repo["filters"]), len(repo["consumers"]), len(repo["bindings"]))
        ] += 1
        event_counts[len(bundle["events"])] += 1
        event_namespaces.update(
            str(item.get("event_namespace")) for item in repo["filters"]
        )
        hosts.add(str(repo["host"]["hostname"]))
        if bundle["processes"]:
            process_scenarios += 1
        if bundle["label"] == 1:
            malicious_classes.update(item["class"] for item in repo["consumers"])

    # Structural cases absent from the primary 40.
    for shape in [
        (1, 2, 2),  # multi-consumer
        (2, 2, 2),  # multi-chain
        (1, 0, 0),  # orphan filter
        (0, 1, 0),  # orphan consumer
        (1, 1, 0),  # missing binding
        (1, 0, 1),  # dangling binding to missing consumer
        (0, 0, 0),  # event-only fallback
    ]:
        assert shapes[shape] > 0, (shape, dict(shapes))
    assert event_counts[0] > 0  # repo-only / missing 5861
    assert event_counts[2] > 0  # duplicate 5861
    assert process_scenarios >= 10
    assert any(ns not in {"root\\cimv2", "root\\default"} for ns in event_namespaces)
    assert {
        "CommandLineEventConsumer",
        "ActiveScriptEventConsumer",
        "LogFileEventConsumer",
        "SMTPEventConsumer",
        "NTEventLogEventConsumer",
    } <= malicious_classes
    assert len(hosts) >= 3


def test_payloads_are_inert_and_test_net_only() -> None:
    forbidden = re.compile(
        r"(mimikatz|meterpreter|cobaltstrike|\\\\?pipe\\\\|sekurlsa|lsass|"
        r"vssadmin\s+delete|bcdedit\s+/set|net\s+user\s+\S+\s+\S+\s+/add)",
        re.I,
    )
    allowed_hosts = {"198.51.100.23"}
    for directory in _dirs():
        blob = (directory / "repository.json").read_text(encoding="utf-8")
        blob += (directory / "wmi_activity.jsonl").read_text(encoding="utf-8")
        blob += (directory / "process_events.jsonl").read_text(encoding="utf-8")
        assert not forbidden.search(blob), directory.name
        for host in re.findall(r"https?://([^/\"\s]+)", blob):
            assert host in allowed_hosts, (directory.name, host)


def test_generation_is_deterministic_and_matches_committed_data(tmp_path: Path) -> None:
    first = build_diversity_scenarios()
    second = build_diversity_scenarios()
    assert first == second

    generate_diversity(tmp_path / "diversity")
    committed = _manifest()
    generated = json.loads((tmp_path / "diversity" / "manifest.json").read_text(encoding="utf-8"))
    assert generated == committed
    committed_files = sorted(path.relative_to(DATASET) for path in DATASET.rglob("*") if path.is_file())
    generated_files = sorted(
        path.relative_to(tmp_path / "diversity")
        for path in (tmp_path / "diversity").rglob("*")
        if path.is_file()
    )
    assert generated_files == committed_files
    for relative in committed_files:
        assert (tmp_path / "diversity" / relative).read_bytes() == (DATASET / relative).read_bytes()


def test_detector_uses_structural_and_fallback_paths() -> None:
    allowlist = load_allowlist()

    def result(name: str) -> dict:
        return analyze_bundle(load_scenario(DATASET / name), allowlist=allowlist)

    assert len(result("DB14_multi_chain_benign_pair")["subscriptions"]) == 2
    assert len(result("DB13_multi_consumer_dual_audit")["subscriptions"]) == 2
    assert result("DB03_builtin_scm_repo_only")["score"] == 0
    assert result("DM13_repo_only_no_5861_cmd")["verdict"] == "malicious"
    assert result("DM14_event_only_fallback_jscript")["verdict"] == "malicious"
    # Four 5861 records for the same chain must collapse to one assessment.
    assert len(result("DM16_duplicate_5861_mixed_users")["subscriptions"]) == 1
    # An orphan filter is still a subscription-level finding, not a crash.
    orphan = result("DM04_orphan_filter_staged_trace")
    assert len(orphan["subscriptions"]) == 1
    assert orphan["subscriptions"][0]["consumer"]["name"] == ""


def test_emulated_benign_is_marked_as_emulated() -> None:
    for item in _manifest()["items"]:
        if "emulated-pattern" in item["tags"]:
            assert item["provenance"] == "emulated-from-documentation"
