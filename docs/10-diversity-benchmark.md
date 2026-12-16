# 10 - Held-out diversity benchmark

**Mục tiêu:** kiểm tra detector trên các cấu trúc và ngữ cảnh **chưa có** trong bộ
primary 40 scenario, mà không thay đổi dataset primary, rule, weight hay allow-list.

- **60 scenario**: 30 benign / 30 malicious
- **38 family**
- **Held-out**: không dùng để chọn rule/weight; không sửa rule sau khi xem kết quả
- **Tái lập**: deterministic, không random/thời gian thực
- **An toàn**: chỉ marker text và TEST-NET-2 `198.51.100.23`; không malware thật

## 1. Vì sao cần bộ này?

Bộ primary có 16 benign / 24 malicious nhưng mọi scenario đều là **1 filter + 1
consumer + 1 binding**, chỉ có 2 event namespace mặc định, không có orphan,
multi-consumer, multi-chain, thiếu 5861, duplicate 5861, event-only fallback;
process telemetry chỉ có ở 4/40 và không có benign từ SCCM/AV/backup.

Bộ này bổ sung các family đó để trả lời câu hỏi: *detector còn hoạt động khi cấu
trúc object, nguồn telemetry, principal hoặc kiểu query thay đổi không?*

> Đây là **held-out stress test**, không phải tập train. Rule/weight đã đóng băng
> trước khi chạy; kết quả dưới đây là baseline trung thực, kể cả false positive
> và false negative. Không tune lại để làm đẹp số.

## 2. Nguồn dữ liệu

| Provenance | Số scenario | Ý nghĩa |
|---|---:|---|
| `simulated-diversity` | 48 | Sinh có kiểm soát theo các family |
| `emulated-from-documentation` | 9 | Mô phỏng pattern SCCM/AV/backup/monitoring từ tài liệu; **không phải** dữ liệu thu thập thật |
| `normalized-baseline` | 3 | Biến thể casing/duplicate/missing-5861 của built-in SCM baseline |

Không có SCCM/AV/backup agent thật trong lab; các mẫu emulated được ghi rõ
`provenance=emulated-from-documentation` và tag `doc-derived` để tránh hiểu nhầm
là dữ liệu thực.

## 3. Cấu trúc và độ phủ

| Dimension | Kết quả |
|---|---|
| Tổng scenario | 60 (30 benign / 30 malicious) |
| Family | 38 |
| Consumer class | 5/5, gồm cả LogFile/SMTP/NTEventLog trong **malicious** |
| Event namespace | 6, gồm custom `root\ccm\Policy`, `root\WMI`, `root\StandardCimv2`, Defender |
| Host/OS metadata | 3 (Windows 10, Windows 11, Server 2022) |
| CreatorSID | 8 giá trị, gồm SYSTEM, Administrators, LocalService, NetworkService, helpdesk, service account |
| Activation user (5861) | 8 giá trị |
| Process telemetry | 11 scenario |
| Missing 5861 / repo-only | 11 scenario |
| Multiple 5861 | 10 scenario |
| Event-only fallback | 3 scenario |
| Multi-consumer | 4 scenario |
| Multi-chain | 2 scenario |
| Orphan filter / consumer | 3 / 3 scenario |
| Missing binding / dangling | 2 / 2 scenario |

### Object shape

| `(filters, consumers, bindings)` | Số scenario | Ý nghĩa |
|---|---:|---|
| `(1, 1, 1)` | 43 | Baseline, nhưng khác family/query/payload |
| `(1, 2, 2)` | 4 | Một filter gắn nhiều consumer |
| `(2, 2, 2)` | 2 | Hai chain độc lập trong cùng bundle |
| `(1, 0, 0)` | 2 | Orphan filter |
| `(0, 1, 0)` | 2 | Orphan consumer |
| `(1, 1, 0)` | 2 | Consumer/filter chưa có binding |
| `(1, 0, 1)` | 1 | Binding trỏ tới consumer không tồn tại |
| `(0, 1, 1)` | 1 | Binding trỏ tới filter không tồn tại |
| `(0, 0, 0)` | 3 | Event-only fallback (repo trống, 5861 có) |

## 4. Kết quả detector (không tune)

```text
strict (malicious only)    TP=28 FP=0 TN=30 FN=2  P=1.000 R=0.933 F1=0.966 FPR=0.000
triage (suspicious+mal.)   TP=30 FP=1 TN=29 FN=0  P=0.968 R=1.000 F1=0.984 FPR=0.033
```

Chi tiết trong [`reports/diversity/summary.md`](../reports/diversity/summary.md)
và [`reports/diversity/metrics.json`](../reports/diversity/metrics.json).

### Strict false negatives

| Scenario | Score | Family | Quan sát |
|---|---:|---|---|
| `DM04_orphan_filter_staged_trace` | 56 | orphan-filter-malicious | Filter độc hại bị bỏ lại, không còn consumer/binding; triage bắt, strict không đủ 60 |
| `DM29_low_noise_system_windir_temp` | 40 | low-noise-evasion | SYSTEM + `%WINDIR%\Temp`; R01+R04 = 40; R05 chưa match biến thể `%WINDIR%` |

DM04 là **staged artifact**: intentional malicious residue, không phải một
execution hoàn chỉnh. Label giữ malicious để đo boundary giữa “cấu hình độc hại
chưa thực thi” và “đã thực thi”; không nên tự động coi đây là benign.

### Triage false positive

| Scenario | Score | Family | Quan sát |
|---|---:|---|---|
| `DB11_emulated_scom_service_log` | 53 | emulated-monitoring | Service account monitoring ghi log vào `C:\ProgramData`; R07+R05+R09+R13+R01 vượt ngưỡng 40 |

Đây là false positive cần review khi triển khai: service account hợp lệ tạo
subscription và ghi log vào ProgramData. Không thêm allow-list sau khi xem kết quả
này; đây là bằng chứng để thiết kế phê duyệt/allow-list dựa trên môi trường thực.

## 5. Cách chạy

```bash
# Sinh bộ diversity (60 scenario)
python3 -m simulator.diversity_scenarios --out data/diversity
# hoặc:
python3 -m simulator.generate_dataset --suite diversity

# Chạy detector + tạo report riêng (không đụng reports/primary)
python3 -m detector.cli scan --dataset data/diversity \
  --json-out reports/diversity/alerts.json \
  --csv-out reports/diversity/per_scenario.csv
python3 -m evaluation.evaluate_diversity \
  --dataset data/diversity --reports reports/diversity

# Regression
python3 -m pytest -q
```

## 6. Ý nghĩa và giới hạn

- **Multichain/multi-consumer:** parser tạo nhiều `Subscription` trong một
  scenario và detector vẫn xử lý được; R12 +5 phản ánh multi-consumer.
- **Missing/duplicate 5861:** repo-only và duplicate-5861 hoạt động đúng; parser
  gộp nhiều 5861 cùng chain, không tạo alert trùng.
- **Fallback:** event-only (không repository) dựng lại subscription từ 5861.
- **Medium-risk consumer:** LogFile/SMTP/NTEventLog trong ngữ cảnh malicious vẫn
  được chấm điểm theo R01 thấp hơn, không bị bỏ qua.
- **Principal:** SYSTEM/LocalService/NetworkService không bị R09; student/admin/
  helpdesk/service account bị R09; activation user 5861 dùng cho R13.

Giới hạn:

1. 48/60 vẫn là synthetic; 9 mẫu SCCM/AV/backup là **emulated**, không phải thu thập thật.
2. Chưa có temporal split, chưa chạy trên nhiều bản Windows thực; metadata host chỉ để kiểm tra parser/context.
3. Activation user của 5861 được cố ý đa dạng để thử R13; trong thực tế permanent consumer mặc định chạy SYSTEM.
4. 2 strict FN và 1 triage FP là **phát hiện có chủ đích**; không sửa rule/weight/allow-list trong bước này.
5. Bộ này không nằm trong `data/checksums.txt` để giữ nguyên hợp đồng checksum của primary 40; tính tái lập được bảo vệ bởi test generation và manifest. Nếu công bố rộng, nên ký/checksum riêng cho held-out set.
