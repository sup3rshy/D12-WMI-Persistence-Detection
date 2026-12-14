# 04 - Đánh giá

Toàn bộ số liệu trong tài liệu này sinh từ:

```bash
python3 -m simulator.generate_dataset --out data/scenarios
python3 scripts/update_checksums.py
python3 -m evaluation.evaluate
```

Artefacts:

- `reports/metrics.json` - số liệu đầy đủ + evidence từng scenario
- `reports/per_scenario.csv` - score/verdict/nhãn
- `reports/confusion_matrix.csv` - strict và triage
- `reports/threshold_sensitivity.csv` - quét ngưỡng 20-100
- `reports/rule_ablation.csv` - bỏ từng rule, đo recall/FPR
- `reports/robustness.csv` - perturbation suite (không dùng để tune)
- `reports/validation.json` - bootstrap CI + ablation + perturbation + external
- `reports/evaluation-report.md` - báo cáo markdown
- `reports/alerts.json` - alert + lý do

---

## 1. Protocol

| Thành phần | Giá trị |
|---|---|
| Đơn vị đánh giá | 1 scenario = 1 permanent subscription chain |
| Số scenario | 40 (16 benign, 24 malicious) |
| Nhãn | `ground_truth.json` do nhóm gán theo hành vi, không theo tên |
| Ngưỡng strict | score >= 60 |
| Ngưỡng triage | score >= 40 |
| Metric | TP/FP/TN/FN, Precision, Recall, F1, FPR, accuracy |
| Test tự động | 56 pytest |
| Thời gian chạy | ~2 giây cho generate + evaluate + validation |

`predicted = 1` khi verdict là `malicious` (strict) hoặc `malicious|suspicious`
(triage). FPR = FP / (FP + TN).

---

## 2. Kết quả

### 2.1 Confusion matrix

| Operating point | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Strict (>= 60) | 23 | 0 | 16 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| Triage (>= 40) | 24 | 0 | 16 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |

### 2.2 Từng scenario

| Scenario | Nhãn | Score | Verdict | Rule chính |
|---|---:|---:|---|---|
| B10_disk_capacity_smtp | 0 | 10 | benign | R01 |
| B11_gpo_refresh | 0 | 25 | benign | R01 |
| B12_disk_inventory_namespace | 0 | 24 | benign | R05, R01, R11 |
| B13_av_service_audit | 0 | 26 | benign | R07, R08, R01 |
| B14_backup_job | 0 | 35 | benign | R01, R05 |
| B15_helpdesk_inventory | 0 | 35 | benign | R01, R05 |
| B16_ops_disk_heartbeat | 0 | 24 | benign | R05, R01, R11 |
| B1_builtin_scm | 0 | 0 | benign | allow-list |
| B2_it_logfile_monitor | 0 | 33 | benign | R07, R05, R01 |
| B3_service_state_audit | 0 | 26 | benign | R07, R08, R01 |
| B4_backup_commandline | 0 | 35 | benign | R01, R05 |
| B5_disk_alert_smtp | 0 | 10 | benign | R01 |
| B6_custom_namespace_ops | 0 | 39 | benign | R07, R05, R01, R11 |
| B7_endpoint_inventory | 0 | 33 | benign | R07, R05, R01 |
| B8_patch_compliance | 0 | 25 | benign | R01 |
| B9_process_audit | 0 | 33 | benign | R07, R05, R01 |
| M10_timer_rundll32 | 1 | 90 | malicious | R01, R14, R04, R05, R09, R13 |
| M11_process_mshta | 1 | 100 | malicious | R03, R01, R04, R07, R08, R09, R13 |
| M12_service_activescript | 1 | 95 | malicious | R01, R06, R07, R05, R08, R09, R13 |
| M13_process_stop_certutil | 1 | 100 | malicious | R03, R01, R14, R04, R07, R05, R09, R13, R08 |
| M14_process_trace_encoded | 1 | 100 | malicious | R01, R02, R04, R07, R09, R13 |
| M15_custom_namespace_timer | 1 | 91 | malicious | R01, R04, R10, R05, R09, R13, R11 |
| M16_timer_bitsadmin | 1 | 100 | malicious | R03, R01, R04, R05, R09, R13 |
| M17_custom_namespace_script | 1 | 100 | malicious | R03, R01, R04, R06, R07, R05, R09, R13, R08, R11 |
| M18_allowlist_clone_encoded | 1 | 100 | malicious | R01, R02, R04, R07, R10, R08, R09, R13 |
| M19_timer_wscript | 1 | 70 | malicious | R01, R04, R05, R09, R13 |
| M1_cmd_marker_timer | 1 | 100 | malicious | R01, R14, R04, R10, R05, R09, R13 |
| M20_process_registry_write | 1 | 91 | malicious | R01, R04, R07, R05, R09, R13, R08 |
| M21_timer_msiexec | 1 | 100 | malicious | R03, R01, R09, R13 (critical override) |
| M22_process_rundll32 | 1 | 95 | malicious | R01, R04, R07, R05, R08, R09, R13 |
| M23_timer_schtasks | 1 | 70 | malicious | R01, R04, R05, R09, R13 |
| M24_activescript_wscript_shell | 1 | 100 | malicious | R01, R04, R06, R07, R05, R08, R09, R13 |
| M2_activescript_masquerade | 1 | 100 | malicious | R01, R06, R07, R10, R05, R08, R09, R13 |
| M3_encoded_powershell | 1 | 100 | malicious | R01, R02, R14, R04, R07, R08, R09, R13 |
| M4_delayed_custom_namespace | 1 | 71 | malicious | R01, R04, R10, R05, R11 |
| M5_network_activescript | 1 | 100 | malicious | R03, R01, R06, R07, R10, R09, R13, R08 |
| M6_stealth_low_noise | 1 | 50 | suspicious | R01, R04, R05 |
| M7_mof_random_names | 1 | 91 | malicious | R01, R06, R07, R05, R09, R13, R08 |
| M8_allowlist_clone | 1 | 100 | malicious | R01, R06, R07, R10, R05, R08, R09, R13 |
| M9_registry_wql | 1 | 85 | malicious | R01, R04, R07, R05, R09, R13 |

Không có false positive ở cả hai operating point. False negative duy nhất ở
strict là M6, được thiết kế để kiểm tra giới hạn của detector.

> **Critical override:** R02/R03/R14 có thể đặt `blocked=true` và `score=100`
> bất kể tổng điểm, nhưng chỉ trong consumer thực thi hoặc child process tương
> ứng. M21 là ví dụ: chỉ có R01+R03+R09+R13 nhưng R03 critical nên được
> hard-override lên 100. Đây là tín hiệu policy cho EDR/SOAR, không phải
> process kill; detector offline vẫn chỉ trả JSON/CLI.

> Điểm cuối là `min(100, tổng weight)`. Vì vậy các scenario 100 điểm có tổng
> weight thô lớn hơn 100.

---

## 3. Threshold sensitivity

| Ngưỡng | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 20 | 24 | 13 | 3 | 0 | 0.649 | 1.000 | 0.787 | 0.812 |
| 25 | 24 | 11 | 5 | 0 | 0.686 | 1.000 | 0.814 | 0.688 |
| 30 | 24 | 7 | 9 | 0 | 0.774 | 1.000 | 0.873 | 0.438 |
| 35 | 24 | 4 | 12 | 0 | 0.857 | 1.000 | 0.923 | 0.250 |
| 40 | 24 | 0 | 16 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 45 | 24 | 0 | 16 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 50 | 24 | 0 | 16 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 55 | 23 | 0 | 16 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| 60 | 23 | 0 | 16 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| 65 | 23 | 0 | 16 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| 70 | 23 | 0 | 16 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| 75 | 20 | 0 | 16 | 4 | 1.000 | 0.833 | 0.909 | 0.000 |
| 80 | 20 | 0 | 16 | 4 | 1.000 | 0.833 | 0.909 | 0.000 |
| 85 | 20 | 0 | 16 | 4 | 1.000 | 0.833 | 0.909 | 0.000 |
| 90 | 19 | 0 | 16 | 5 | 1.000 | 0.792 | 0.884 | 0.000 |
| 95 | 15 | 0 | 16 | 9 | 1.000 | 0.625 | 0.769 | 0.000 |
| 100 | 13 | 0 | 16 | 11 | 1.000 | 0.542 | 0.703 | 0.000 |

Diễn giải:

- **20-25:** B2 (33), B3 (26), B4 (35), B6 (39), B7 (33), B8 (25), B9 (33),
  B11 (25), B13 (26), B14 (35), B15 (35), B16 (24)... rơi vào alert; FPR rất cao.
- **30:** 7 FP; **35:** 4 FP (B4, B6, B14, B15).
- **40-50:** vùng tối ưu trên dataset này; B6 (39) vẫn benign, M6 (50) được bắt.
- **55-70:** M6 rơi khỏi strict, recall còn 0.958.
- **75+:** M4 (71), M19/M23 (70) rơi; **90+:** M9 (85) rơi.

Ngưỡng mặc định 60 là lựa chọn bảo thủ cho SOC: giảm alert rác, chấp nhận đẩy
M6 sang triage. Nếu ưu tiên recall, đặt 40-50; nếu ưu tiên precision tuyệt đối,
60 vẫn giữ FPR = 0.

---

## 4. Phân tích lỗi

### 4.1 False negative: M6 low-noise (score 50, strict)

M6 mô phỏng attacker có kiến thức về detector:

| Thay đổi | Rule bị mất | Điểm mất |
|---|---|---:|
| Chạy dưới SYSTEM | R09, R13 | 20 |
| Tên trung tính (`Inventory Sync`) | R10 | 15 |
| Không có process telemetry | R14 | 20 |
| Đường dẫn `C:\Windows\Temp` thay vì `%PUBLIC%` | vẫn khớp R05 | 0 |

Còn lại: R01 (25) + R04 (15) + R05 (10) = 50.

Kết luận: nếu attacker có quyền SYSTEM và chủ động né tên/đường dẫn/telemetry,
detector tĩnh chỉ đạt mức "suspicious". Đây là lý do cần:

- bật Sysmon/EDR để lấy lại R14;
- theo dõi 5861 với user context;
- review các subscription lạ trong `root\subscription` theo baseline;
- không chỉ dựa vào tên object.

Ở ngưỡng triage 40, M6 được đưa vào hàng đợi điều tra, đúng mục tiêu thiết kế.

### 4.2 Hard negatives sát ngưỡng: B4/B14/B15 (35)

Ba backup/helpdesk job dùng `CommandLineEventConsumer` hợp lệ nhưng vẫn nhận
R01 (25) vì class consumer có khả năng thực thi, và R05 (10) vì log đích nằm
trong `C:\ProgramData`. Điểm 35 nằm dưới ngưỡng 40 nhưng trên 30: nếu hạ ngưỡng
để bắt M6, cả ba sẽ thành false positive. Đây là trade-off định lượng, không
phải giả định.

### 4.3 Hard negative: B6 custom namespace (39)

Operations probe dùng `LogFileEventConsumer` trong `root\OpsMonitoring`:
R01 (8) + R05 (10) + R07 (15) + R11 (6) = 39, chỉ dưới triage 1 điểm. Trường hợp
này chứng minh "custom namespace" một mình không đủ kết luận malicious, đồng thời
giải thích vì sao ngưỡng 40 được chọn thay vì 35.

### 4.4 Nhóm benign B2/B3/B5 và B7-B16

- B2/B7/B9: `LogFileEventConsumer` + `ProgramData` + WQL nhạy cảm = 33.
- B3/B13: `NTEventLogEventConsumer` + `WITHIN 60` + `Win32_Service` = 26.
- B5/B10: `SMTPEventConsumer` + `Win32_LogicalDisk` = 10.
- B8/B11: CommandLine chạy `wusa`/`gpupdate` trên timer = 25.
- B12/B16: custom namespace + `Win32_LogicalDisk` = 24.
- B14/B15: CommandLine backup/helpdesk = 35.

Các mẫu này giữ FPR = 0 ở ngưỡng 40 và cho thấy R07/R01 một mình không đủ kết
luận; cần kết hợp consumer class, đường dẫn và hành vi.

### 4.5 B1 built-in SCM (0)

Khớp allow-list chính xác. Tên/query/class/CreatorSID lấy từ export thật trên
host Windows 11; file trong `data/scenarios` là bản chuẩn hóa của generator, raw
export nằm ở `data/live/`. Allow-list yêu cầu cả `filter_namespace` và
`consumer_namespace`, nên M8/M18 (clone tên built-in nhưng khác class/query)
không được miễn trừ.

### 4.6 M8/M18 allow-list clone

M8 dùng đúng tên `SCM Event Log Filter` / `SCM Event Log Consumer` nhưng
`ActiveScriptEventConsumer`, query process-creation và script ghi marker. M18
dùng cùng tên nhưng `CommandLineEventConsumer` và encoded PowerShell. Cả hai bị
chấm 100 và `allowlisted = false`, chứng minh allow-list không chỉ so tên.

---

### 4.7 Các family malicious mở rộng

M10-M24 kiểm tra các bề mặt mới: rundll32 (`M10`, `M22`), mshta (`M11`),
service modification (`M12`), process deletion (`M13`), `Win32_ProcessStartTrace`
(`M14`), custom namespace (`M15`, `M17`), bitsadmin (`M16`), allow-list clone
(`M18`), wscript (`M19`), reg add (`M20`), msiexec (`M21`), schtasks (`M23`) và
ActiveScript WScript.Shell (`M24`). Tất cả đều ≥ 70 điểm. M19/M23 thấp nhất
(70) vì chỉ có R01+R04+R05+R09+R13; M21 chỉ có R01+R03+R09+R13 nhưng R03 là
critical indicator nên được hard-override lên 100, thể hiện chính sách
"không để tín hiệu tải mã từ xa bị pha loãng bởi tổng điểm".

## 5. Kiểm chứng trên host thật (read-only)

Chạy `scripts/run_live.sh` trên laptop Windows 11:

```
collector: filters=1 consumers=1 bindings=1
event log: ~1.2k events (5857/5858/5859/5860/5861)
detector (repository): BENIGN score=0
detector (events only): BENIGN score=0
```

Object duy nhất là `SCM Event Log Filter` / `SCM Event Log Consumer`, được
allow-list. Kết quả này xác nhận:

1. Collector đọc được repository thật và chuyển đúng schema.
2. Parser 5861 xử lý được message thật của Windows 11.
3. Detector không báo động với baseline hợp lệ.

Log: `reports/live-scan.txt`, `reports/live-scan.json`,
`data/live/repository.json`, `data/live/wmi_activity.jsonl`.

---

## 5b. Kiểm chứng PoC thật trong VM (held-out, không dùng để tune rule)

Sau khi hoàn tất detector, nhóm chạy PoC V1 thật trong VM Windows 10 22H2
(VirtualBox 7.0.26, snapshot `clean-baseline`) để lấy dữ liệu **held-out** -
không scenario nào trong bộ 40 mẫu được dùng lại.

```
VM            : NT230LAB, Windows 10 22H2 build 19045
Account       : NT230LAB\student (high integrity qua elevated console)
Object tạo    : __EventFilter + CommandLineEventConsumer + __FilterToConsumerBinding
Namespace     : root\subscription, EventNamespace = root\default
Marker        : C:\Users\Public\nt230_d12_marker.txt = "NT230-D12-MARKER"
Thời gian     : marker xuất hiện ~23 giây sau khi tạo subscription
Event log     : 5861 ghi nhận binding; 5857/5858/5859/5860 cũng có
Detector      : MALICIOUS score=60/100 (R01 +25, R04 +15, R05 +10, R09 +10)
Kết luận      : true positive trên dữ liệu thật; built-in SCM filter vẫn benign
```

Điểm 60 thấp hơn 70 của bản render dry-run vì event 5861 thật ghi
`User = NT AUTHORITY\SYSTEM` (R13 không kích hoạt), trong khi dry-run gán user
`student`. Đây là khác biệt telemetry có thật, không phải lỗi detector; R09 vẫn
bắt được `CreatorSID` của `student`.

Bằng chứng: `reports/vm-live/` (`poc-v1.json`, `marker.txt`,
`repository.json`, `wmi_activity.jsonl`, `runner.log`, `detector-scan.txt`).

Lần chạy thật này cũng phát hiện một bug mà dry-run bỏ sót: filter timer phải
dùng `EventNamespace = root\default` và không nên đặt `NumEvents = 1`. Bug đã
được sửa trong `poc/Invoke-WmiSubscription.ps1` và có regression test
`tests/test_poc_timer_config.py`.

---

## 5c. Persistence qua reboot (held-out, mới)

Đây là bằng chứng cốt lõi của T1546.003: object phải nằm trong repository và
tiếp tục hoạt động sau khi OS khởi động lại.

| Bước | Bằng chứng |
|---|---|
| Tạo V1 với `-Keep`, timer 30 s, xóa marker trước reboot | `create.log`, `objects-before-reboot.txt` (1 filter / 1 consumer / 1 binding), `create-evidence.json` |
| Reboot guest | `shutdown /r /t 5 /f`; `LastBootUpTime = 2026-11-18T14:11:14Z` |
| Sau boot, object vẫn còn | `objects-after-reboot.txt` (1 / 1 / 1), `summary.json` |
| Timer tạo lại marker | `marker-after-reboot.txt` = `NT230-D12-MARKER`; `marker_created_utc = 2026-11-18T14:12:15Z` (sau boot) |
| Detector | `MALICIOUS 60/100` trên repository; `MALICIOUS 60/100` trên events-only |
| Cleanup | `removed=4`, remaining filters/consumers/bindings = 0/0/0 |
| Rollback | snapshot `clean-baseline` restore, VM poweroff |

Bằng chứng: `reports/vm-live/reboot/` (`summary.json`, `create.log`,
`verify.log`, `marker-after-reboot.txt`, `repository.json`,
`wmi_activity.jsonl`, `cleanup.txt`, `detector-scan*.txt`).

Harness tái lập: `scripts/vm/Reboot-Persistence-Test.ps1` (phase `Create` /
`Verify`) và `scripts/vm/run-create.cmd`, `run-verify.cmd`. Đây là script lab,
phải chạy elevated trong VM có snapshot; không dùng trên host vật lý.

---

## 6. Validation bổ sung (không dùng để chọn weight)

### 6.1 Bootstrap 95% CI

Resample 2000 lần, seed 1234:

| Operating point | Metric | 95% CI |
|---|---|---:|
| strict | precision | 1.000-1.000 |
| strict | recall | 0.857-1.000 |
| strict | F1 | 0.923-1.000 |
| strict | FPR | 0.000-0.000 |
| triage | precision / recall / F1 / FPR | 1.000 / 1.000 / 1.000 / 0.000 |

CI rộng phản ánh đúng N nhỏ; không nên đọc 1.000 của triage như bằng chứng tổng
quát hóa.

### 6.2 Rule ablation

Tắt từng rule và đo recall (baseline strict 0.958, triage 1.000):

| Rule | Strict recall | Triage recall | Strict recall drop |
|---|---:|---:|---:|
| R01 | 0.792 | 0.958 | 0.167 |
| R04 | 0.833 | 0.958 | 0.125 |
| R03 | 0.917 | 1.000 | 0.042 |
| R10 | 0.917 | 1.000 | 0.042 |
| R02/R05/R06/R07/R08/R09/R11/R12/R13/R14 | 0.958 | 1.000 | 0.000 |

R01/R04 là các rule "carry" nhiều scenario nhất; R03/R10 chỉ ảnh hưởng strict.
Các rule còn lại đóng góp vào score nhưng không làm thay đổi quyết định ở
operating point này. Đây là thông tin cần thiết để tránh tưởng rằng 14 rule đều
quan trọng như nhau.

### 6.3 Perturbation robustness

Các phép biến đổi deterministic trên catalogue, **không** nằm trong `data/scenarios`:

| Family | Malicious | Strict recall | Triage recall | Benign | Strict FPR | Triage FPR |
|---|---:|---:|---:|---:|---:|---:|
| rename_neutral | 24 | 0.917 | 1.000 | 16 | 0.000 | 0.000 |
| path_relocate | 11 | 1.000 | 1.000 | 9 | 0.000 | 0.000 |
| sid_switch | 24 | 0.875 | 1.000 | 16 | 0.000 | 0.8125 |
| polling_change | 13 | 1.000 | 1.000 | 10 | 0.000 | 0.400 |
| namespace_move | 24 | 0.958 | 1.000 | 16 | 0.000 | 0.250 |
| telemetry_gap | 24 | 0.958 | 1.000 | 16 | 0.000 | 0.0625 |

- Đổi tên trung tính làm M4/M6 rơi khỏi strict (mất R10), nhưng triage vẫn bắt
  24/24.
- Đổi principal của benign subscription làm một số mẫu thành *suspicious* (triage
  FPR 0.8125), nhưng **không** thành malicious (strict FPR 0).
- `sid_switch` cũng làm M19/M21/M23 rơi khỏi strict vì mất R09/R13, nhưng vẫn ở
  triage. Đây là lý do triage phải là hàng đợi review, không phải auto-block.

### 6.4 External validation

| Sample | Nguồn | Expected | Score | Verdict | Correct |
|---|---|---:|---:|---|---:|
| vm-live-v1 | VM thật, lần chạy đầu | 1 | 60 | malicious | 1 |
| vm-live-reboot | VM thật, sau reboot | 1 | 60 | malicious | 1 |
| host-live-scm | host thật, read-only | 0 | 0 | benign | 1 |
| poc-POC_V1..V5 | PoC dry-run render | 1 | 70/100/100/91/95 | malicious | 5 |

External: TP=7, FP=0, TN=1, FN=0. Đây là các mẫu không tham gia chọn weight.

---

## 7. Threats to validity

| Loại | Vấn đề | Giảm thiểu |
|---|---|---|
| Internal validity | Rule weight được chọn sau khi xem scenario, có nguy cơ overfit | Công bố toàn bộ weight; ablation; threshold sensitivity; perturbation suite không dùng để tune |
| Construct validity | "Malicious" trong dataset là nhãn do nhóm gán, không phải malware thật | Label guide rõ ràng; mọi payload chỉ ghi marker |
| External validity | 40 scenario, 1 phiên bản Windows, không có drift | Nêu rõ giới hạn; external validation trên VM/host thật |
| Reliability | Format 5861 có thể thay đổi | Test với message thật; parser fallback repository; test malformed JSONL |
| Telemetry bias | Sysmon chỉ có ở một số scenario | Báo cáo điểm có/không R14; M4/M6 là static-only |
| Label leakage | Không có train/test split riêng | Tất cả là test; weight không học tự động; perturbation/external held-out |
| Selection bias | B1 lấy từ host thật, B2-B6 do nhóm tạo | Ghi rõ provenance trong dataset card |
| Small sample | N=40 vẫn chưa đủ power thống kê | Bootstrap CI + báo cáo trung thực |

---

## 8. So sánh với rubric

| Yêu cầu | Kết quả |
|---|---|
| >= 3 benign + >= 3 PoC/biến thể | 16 benign + 24 malicious (V1-V24) |
| Precision/Recall/F1/FPR | Có, ở 2 operating point + threshold sweep |
| Log/telemetry | Repository JSON, WMI-Activity JSONL, process JSONL, live export, VM reboot |
| Hướng dẫn tái lập | `docs/05-reproduction.md`, `scripts/run_all.sh`, `scripts/update_checksums.py --check`, CI |
| Phân tích lỗi | M6 FN, B4/B6 hard negative, threshold sweep, perturbation |
| An toàn | VM guard, không chạy PoC trên host vật lý, marker-only, snapshot rollback |
