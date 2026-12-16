# Held-out diversity benchmark - detector report

- Dataset: `data/diversity`
- Scenarios: 60 (30 benign / 30 malicious)
- Held out from rule/weight/allow-list tuning; do not tune on these cases.

## Metrics

| Operating point | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| strict (malicious only) | 28 | 0 | 30 | 2 | 1.000 | 0.933 | 0.966 | 0.000 |
| triage (suspicious+malicious) | 30 | 1 | 29 | 0 | 0.968 | 1.000 | 0.984 | 0.033 |

## Strict false negatives

- `DM04_orphan_filter_staged_trace`: score 56 (orphan-filter-malicious)
- `DM29_low_noise_system_windir_temp`: score 40 (low-noise-evasion)

## Triage false positives

- `DB11_emulated_scom_service_log`: score 53 (emulated-monitoring)

## Coverage

| Dimension | Value |
|---|---|
| Object shapes sorted `(filters, consumers, bindings)` | {'(0, 0, 0)': 3, '(0, 1, 0)': 2, '(0, 1, 1)': 1, '(1, 0, 0)': 2, '(1, 0, 1)': 1, '(1, 1, 0)': 2, '(1, 1, 1)': 43, '(1, 2, 2)': 4, '(2, 2, 2)': 2} |
| Consumer classes | {'ActiveScriptEventConsumer': 6, 'CommandLineEventConsumer': 21, 'LogFileEventConsumer': 15, 'NTEventLogEventConsumer': 14, 'SMTPEventConsumer': 4} |
| Creator SIDs | 8 distinct |
| Activation users | 8 distinct |
| Event namespaces | {'root\\Microsoft\\Windows\\Defender': 2, 'root\\StandardCimv2': 1, 'root\\WMI': 1, 'root\\ccm\\Policy': 1, 'root\\cimv2': 41, 'root\\default': 10} |
| Hosts | {'NT230-LAB-SRV': 7, 'NT230-LAB-W10': 46, 'NT230-LAB-W11': 7} |
| Provenance | {'emulated-from-documentation': 9, 'normalized-baseline': 3, 'simulated-diversity': 48} |
| Process telemetry | 11 scenarios |
| Missing 5861 | 11 scenarios |
| Multiple 5861 | 10 scenarios |
| Event-only fallback | 3 scenarios |
| Multi-consumer | 4 scenarios |
| Multi-chain | 2 scenarios |
| Orphan filter / consumer | 3 / 3 scenarios |
| Missing binding / dangling | 2 / 2 scenarios |
