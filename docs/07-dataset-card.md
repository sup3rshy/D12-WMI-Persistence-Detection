# 07 - Dataset card

**Tên:** NT230 D12 WMI Event Subscription dataset
**Phiên bản:** 1.4
**Ngày:** 2026-12-16
**Người tạo:** nhóm đồ án NT230 (DEV Track D12)
**Loại:** telemetry mô phỏng + baseline thật + 2 lần chạy PoC thật trong VM (lần đầu + reboot) + held-out diversity emulated
**License:** dùng cho học phần NT230; không chứa malware thật

---

## 1. Nguồn gốc (provenance)

| Nguồn | Sử dụng |
|---|---|
| Host phân tích Windows 11 (Acer Nitro) | B1: export read-only `SCM Event Log Filter` + 5861 thật |
| VM Windows 10 22H2 (VirtualBox, snapshot) | Held-out validation: PoC V1 thật + persistence qua reboot, không dùng để tune rule |
| `simulator/scenario_catalog.py` | B1-B6, M1-M9: dựng theo đúng schema của collector |
| `simulator/expanded_scenarios.py` | B7-B16, M10-M24: mở rộng family/trigger/consumer |
| `simulator/generate_dataset.py` | Sinh file deterministic, không random |

B1 là **bản chuẩn hóa** của object SCM thật: tên/query/class/CreatorSID lấy từ
export read-only trên host Windows 11 (`data/live/`), sau đó generator render lại
với host lab, timestamp cố định và property rút gọn để deterministic. Bản raw
thật nằm ở `data/live/repository.json` và `data/live/wmi_activity.jsonl`; không
nên nói B1 là file copy byte-for-byte từ host.

Ngoài bộ 40 scenario, nhóm còn các mẫu **held-out** lấy từ PoC chạy thật trong VM:
`reports/vm-live/out/` (lần chạy đầu) và `reports/vm-live/reboot/` (sau reboot).
Các mẫu này không nằm trong `data/scenarios`, không được dùng để chọn
rule/weight, và chỉ dùng để kiểm chứng detector có hoạt động trên telemetry thật
hay không. Kết quả: `MALICIOUS 60/100` (R01/R04/R05/R09) cho cả hai, trong khi
built-in SCM filter vẫn benign.

Các scenario còn lại được thiết kế để bao phủ biến thể:

| Variant | Thay đổi so với baseline | Mục đích |
|---|---|---|
| V1 | Timer + CommandLine | Baseline persistence |
| V2 | Process WQL + tên masquerade + ActiveScript | Filter/name/consumer variation |
| V3 | Encoded PowerShell + polling 2s | Obfuscation |
| V4 | Namespace `root\NT230Lab` + delay 300s | Namespace/trigger delay, static-only |
| V5 | JScript + network primitive (inert) | Content detection |
| V6 | SYSTEM + tên trung tính + `C:\Windows\Temp` + không process telemetry | Low-noise evasion |
| V7 | Tên GUID, process WQL, VBScript dropper | MOF-style/random name |
| V8 | Tên built-in + class/query/payload khác | Allow-list bypass |
| V9 | Registry key-change WQL + command-line marker | Registry trigger |
| V10 | Timer + rundll32 với DLL trong `C:\Users\Public` | Payload LOLBin |
| V11 | Process WQL + mshta + URL TEST-NET-2 | Network/mshta |
| V12 | Service modification WQL + ActiveScript | Trigger/consumer mới |
| V13 | Process deletion WQL + certutil | Trigger/network |
| V14 | `Win32_ProcessStartTrace` + encoded PowerShell | Extrinsic trace |
| V15 | Custom namespace + masquerade + copy payload | Namespace/name |
| V16 | Timer + bitsadmin | Transfer |
| V17 | Custom namespace + JScript network primitive | Script/network |
| V18 | Built-in names + encoded PowerShell | Allow-list bypass |
| V19 | Timer + wscript | Script host |
| V20 | Process WQL + reg add Run key | Registry write |
| V21 | Timer + msiexec URL | Installer |
| V22 | Process WQL + rundll32 | Payload |
| V23 | Timer + schtasks qua cmd | Task creation |
| V24 | Process WQL + ActiveScript WScript.Shell | Inline script |

Các benign control cũng được mở rộng: B4 backup `robocopy`, B5 SMTP disk alert,
B6 operations probe trong namespace riêng (39 điểm), B7-B16 thêm inventory,
patch compliance, process audit, GPO, disk, AV service audit, backup, helpdesk
và operations. Đây là các hard negative để đo false positive, không phải mẫu
thu thập từ SCCM/AV thật.

---

## 2. Thành phần

```
data/
├── scenarios/
│   ├── B1_builtin_scm/
│   │   ├── repository.json
│   │   ├── wmi_activity.jsonl
│   │   ├── process_events.jsonl
│   │   └── ground_truth.json
│   ├── B2_it_logfile_monitor/ ... B6_custom_namespace_ops/
│   ├── ...
│   └── M9_registry_wql/
├── live/                     # export read-only từ host phân tích
│   ├── repository.json
│   └── wmi_activity.jsonl
├── ground_truth.csv
└── manifest.json
```

| File | Schema | Ghi chú |
|---|---|---|
| `repository.json` | filters/consumers/bindings | output của collector |
| `wmi_activity.jsonl` | EventId, TimeCreated, User, Message | 5861 chứa definition |
| `process_events.jsonl` | Image, ParentImage, CommandLine, User | Sysmon-style, có thể rỗng |
| `ground_truth.json` | scenario_id, label, category, variant, tags | nhãn |
| `manifest.json` | counts, variants, items | tổng hợp |

---

## 3. Thống kê

| Chỉ số | Giá trị |
|---|---|
| Tổng scenario | 40 |
| Benign | 16 (B1-B16) |
| Malicious | 24 (M1-M24) |
| Số variant malicious | 24 (V1-V24) |
| Consumer class | CommandLine, ActiveScript, LogFile, NTEventLog, SMTP |
| Namespace | `root\subscription`, `root\NT230Lab`, `root\OpsMonitoring`, `root\Inventory`, `root\HiddenOps` |
| Có process telemetry | 4/40 (M1, M3, M10, M13) |
| Có 5861 | 40/40 |
| Kích thước `data/scenarios` | ~116 KB (115,985 bytes) |
| Toàn bộ `data/` (kèm live export) | ~790 KiB |
| Mẫu held-out ngoài bộ chính | 2 (PoC V1 chạy thật + reboot) |

Phân bố này vẫn nhỏ nhưng đã có đủ benign control và biến thể để đo trade-off.
Ưu tiên chất lượng, provenance và khả năng tái lập hơn số lượng; bootstrap CI
trong `reports/validation.json` cho thấy độ bất định còn lớn với N=40.

### 3b. Held-out diversity benchmark (riêng, không sửa primary)

Từ 2026-12-16, repo có thêm **60 scenario held-out** tại `data/diversity/`:
30 benign / 30 malicious, 38 family, được thiết kế để bù các khoảng trống của
primary mà không thay đổi 40 scenario, rule, weight hay allow-list:

- 43 scenario vẫn `(1 filter, 1 consumer, 1 binding)`, nhưng có thêm:
  `(1, 2, 2)` multi-consumer, `(2, 2, 2)` multi-chain, orphan filter/consumer,
  missing binding, dangling binding và event-only fallback;
- 11 scenario thiếu 5861 (repo-only), 10 scenario có nhiều 5861, 11 scenario
  có process telemetry;
- event namespace ngoài `root\cimv2`/`root\default`; 8 CreatorSID, 8 activation
  user; 3 host/OS metadata; đủ 5 consumer class, kể cả LogFile/SMTP/NTEventLog
  trong ngữ cảnh malicious;
- 9 mẫu pattern SCCM/AV/backup/monitoring là **emulated-from-documentation**,
  không phải dữ liệu thu thập thật; 48 mẫu còn lại là simulated-diversity.

Kết quả baseline (không tune):

| Operating point | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Strict ≥ 60 | 28 | 0 | 30 | 2 | 1.000 | 0.933 | 0.966 | 0.000 |
| Triage ≥ 40 | 30 | 1 | 29 | 0 | 0.968 | 1.000 | 0.984 | 0.033 |

Chi tiết và cách chạy: [`docs/10-diversity-benchmark.md`](10-diversity-benchmark.md),
[`reports/diversity/summary.md`](../reports/diversity/summary.md). Bộ này không
nằm trong `data/checksums.txt` để giữ hợp đồng checksum primary; tính tái lập
được kiểm tra bởi `tests/test_diversity.py`.

---

## 4. Label guide

### Benign

Một subscription được gán `label=0` khi:

- consumer không thực thi command/script tùy ý, **hoặc**
- là thành phần built-in của Windows, **và**
- có mục đích vận hành rõ ràng (monitoring, audit), **và**
- không có dấu hiệu obfuscation/network/user-writable path.

### Malicious

`label=1` khi hội đủ:

- có permanent subscription trong repository, **và**
- consumer thực thi hành động (command/script), **và**
- hành động ghi marker ra vị trí người dùng ghi được, **và**
- không có phê duyệt vận hành (không nằm trong allow-list).

Nhãn dựa trên **hành vi và ngữ cảnh**, không dựa trên tên object. Ví dụ M2 dùng
tên `SCM Event Log Filter` nhưng vẫn là malicious vì consumer là ActiveScript ghi
file.

---

## 5. Cách tái sinh

```bash
python3 -m simulator.generate_dataset --out data/scenarios
```

Deterministic: không dùng random, không phụ thuộc thời gian thực (timestamp cố
định trong catalog). Chạy lại cho cùng nội dung.

Kiểm tra:

```bash
sha256sum data/scenarios/*/repository.json | sort
python3 -m pytest tests/test_dataset.py -q
```

### 5b. Held-out collection từ VM (không tái sinh bằng generator)

```text
reports/vm-live/out/repository.json        # filter/consumer/binding thật
reports/vm-live/out/wmi_activity.jsonl     # 5861/5859/5860 thật
reports/vm-live/out/marker.txt             # NT230-D12-MARKER
reports/vm-live/out/poc-v1.json            # timeline + verdict

reports/vm-live/reboot/summary.json        # verdict=persisted, marker sau boot
reports/vm-live/reboot/marker-after-reboot.txt
reports/vm-live/reboot/objects-after-reboot.txt
reports/vm-live/reboot/repository.json     # object sau reboot
reports/vm-live/reboot/wmi_activity.jsonl
```

Các file này **không** nằm trong `data/checksums.txt` và không được generator
sinh lại; chúng là bằng chứng của các lần chạy có kiểm soát trong VM
`NT230-D12-WinLab`, đã rollback snapshot sau khi thu thập. `data/checksums.txt`
chỉ cover telemetry của dataset + live snapshot và được kiểm tra bởi
`tests/test_checksums.py`.

---

## 6. An toàn

- Không có binary, shellcode, malware thật.
- Không có network call; URL duy nhất là `198.51.100.23` (TEST-NET-2).
- Không có credential/token/PII.
- Marker chỉ là text.
- B1 chứa tên host thật; làm sạch trước khi công bố ngoài lớp.

---

## 7. Giới hạn

1. **Quy mô nhỏ:** 40 scenario vẫn không đủ để kết luận thống kê; bootstrap 95% CI
   cho strict recall là 0.857-1.000.
2. **Thiếu đa dạng môi trường:** 1 phiên bản Windows, 1 cấu hình.
3. **Nhãn do nhóm tạo:** không có chuyên gia độc lập, không có inter-rater agreement.
4. **Không có temporal split:** tất cả dùng để evaluate, không có train/test riêng.
5. **Mô phỏng:** hành vi thật của attacker có thể khác (random name, MOF, xóa dấu vết).
6. **Negative đã đa dạng hơn nhưng vẫn hạn chế:** primary 16 benign vẫn do nhóm
   thiết kế, chưa có subscription thật của SCCM/AV/monitoring agent. Held-out set
   đã thêm pattern emulated SCCM/AV/backup/monitoring, nhưng đây vẫn là mô phỏng
   tài liệu, không phải dữ liệu thu thập thật.
7. **5861 format:** phụ thuộc phiên bản Windows; cần test thêm trên Windows Server.

---

## 8. Hướng mở rộng

- Thêm benign **thật** từ SCCM, monitoring agent, backup agent (held-out hiện có
  pattern emulated, chưa phải thu thập thật).
- Chạy `mofcomp` thật thay vì mô phỏng M7; thêm namespace ngẫu nhiên và
  `SMTPEventConsumer` bị lạm dụng.
- Sinh thêm biến thể bằng parameter sweep (tên/path/SID/timer) và giữ một tập
  held-out riêng để đo generalization thay vì tune weight (đã có bước đầu với
  `data/diversity/`).
- Thu thập trên Windows 10/11/Server 2019/2022; held-out hiện chỉ có metadata
  host/OS, chưa có dữ liệu thật từ các bản Windows đó.
- Thêm temporal split và drift analysis.
- Ký số/checksum cho từng file và publish kèm data card.
