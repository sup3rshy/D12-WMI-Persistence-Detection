# 09 - Kịch bản quay clip dataset & detector

**Mục tiêu clip:** giải thích dataset 40 scenario đến từ đâu, cách detector chấm
một benign/malicious, kết quả strict/triage, threshold trade-off và validation.

**Thời lượng mục tiêu:** 8-10 phút.  
**Độ phân giải:** 1920x1080, 30 fps.  
**Công cụ gợi ý:** OBS + micro; terminal font 16-18; bật cursor highlight.

> Clip này chạy hoàn toàn trên host (Linux/WSL), không cần VM. Không cần quay
> password hay dữ liệu cá nhân. Nếu chạy `run_all.sh`, repo phải sạch trước khi
> quay để cảnh `git status` cuối clip có ý nghĩa.

---

## 0. Chuẩn bị trước khi quay

- [ ] `cd /mnt/d/D12-WMI-Persistence-Detection`
- [ ] `git status --short` phải rỗng.
- [ ] `python3 --version` >= 3.11; `pytest` đã cài.
- [ ] Đã chạy thử các lệnh dưới đây một lần.
- [ ] Mở sẵn các file: `data/manifest.json`, `reports/confusion_matrix.csv`,
      `reports/evaluation-report.md`, `reports/validation.json`.
- [ ] Tắt notification; đặt terminal 120x35; font 16.
- [ ] Chuẩn bị slide tiêu đề và slide rubric (A/B/C/D) nếu muốn chèn.

### Câu chốt cần nhớ

> Dataset **không phải malware thật**. B1 là bản chuẩn hóa từ export thật trên
> host; raw thật ở `data/live/`. B2-B16/M1-M24 do simulator sinh deterministic.
> VM evidence là held-out, không dùng để tune rule.

---

## 1. Kịch bản từng cảnh

| Thời gian | Cảnh | Hình ảnh | Lời thoại chính |
|---:|---|---|---|
| 0:00-0:20 | Mở đầu | Slide | Giới thiệu dataset + detector D12 |
| 0:20-1:20 | Dataset overview | Manifest, cây thư mục | 40 scenario, 16 benign/24 malicious |
| 1:20-2:20 | Provenance | `data/live`, `reports/vm-live` | Thật vs tổng hợp vs held-out |
| 2:20-3:10 | Một scenario | `B6` repository + 5861 | Filter/consumer/binding; 5861 |
| 3:10-4:00 | Detector B6 | CLI | 39 điểm benign, hard negative |
| 4:00-4:50 | Detector M8 | CLI | 100 điểm, allow-list clone |
| 4:50-5:30 | Event-only | CLI `--source events` | 5861 đủ dựng lại definition |
| 5:30-6:30 | Toàn dataset | CLI + confusion matrix | Strict 23/16/1, triage 24/24 |
| 6:30-7:10 | Threshold | CLI ngưỡng 35 | 36/40, 4 FP; vì sao chọn 40 |
| 7:10-8:10 | Validation | `validation.json` | Bootstrap, ablation, perturbation, external |
| 8:10-8:50 | Reproducibility | `run_all.sh`, checksum | Deterministic, git sạch |
| 8:50-9:10 | Kết | Slide rubric | Tóm tắt minh chứng B/C/D |

### Cảnh 0 - Mở đầu (0:00-0:20)

**Hình:** slide:

```text
D12 - WMI Event Subscription Dataset
40 scenarios | 16 benign | 24 malicious
Detector: 14 rule, 6 lớp tín hiệu
```

**Lời thoại:**

> "Đây là dataset và detector của đề tài D12. Clip này giải thích dataset đến
> từ đâu, cách detector chấm điểm, và vì sao kết quả strict khác triage."

### Cảnh 1 - Dataset overview (0:20-1:20)

**Thao tác:**

```bash
python3 - <<'PY'
import json
m = json.load(open("data/manifest.json"))
print("scenarios:", m["scenarios"])
print("benign:", m["benign"], "malicious:", m["malicious"])
print("variants:", ", ".join(m["variants"]))
PY
```

Hoặc mở trực tiếp [`data/manifest.json`](../data/manifest.json).

**Kỳ vọng:**

```text
scenarios: 40
benign: 16 malicious: 24
variants: V1, V10, ..., V24
```

**Lời thoại:**

> "Dataset có 40 scenario: 16 benign và 24 malicious, với 24 biến thể V1-V24.
> Mỗi scenario là một thư mục gồm repository, event log, process telemetry tùy
> chọn và ground truth. Manifest tổng hợp số lượng và variant."

### Cảnh 2 - Provenance (1:20-2:20)

**Hình:** mở [`docs/07-dataset-card.md`](07-dataset-card.md) mục 1, hoặc chạy:

```bash
ls data/live
ls reports/vm-live/out
ls reports/vm-live/reboot
```

**Lời thoại:**

> "Dataset có ba lớp nguồn. Một: `data/live/` là export read-only thật từ host
> Windows 11 — 1 subscription built-in `SCM Event Log Filter` và khoảng 1.2k
> event WMI-Activity. Hai: `reports/vm-live/` là hai lần chạy PoC V1 thật trong
> VM Windows 10, gồm cả reboot; đây là held-out, không dùng để chọn rule.
> Ba: B2-B16 và M1-M24 do `simulator/` sinh deterministic theo schema collector.
> B1 trong `data/scenarios/` là bản chuẩn hóa của object SCM thật, không phải
> file copy byte-for-byte; raw thật nằm ở `data/live/`."

**Nhấn mạnh:**

> "Không có mẫu malware thật, không lấy từ VirusTotal hay dataset công khai.
> Payload chỉ là marker text hoặc URL TEST-NET-2 inert."

### Cảnh 3 - Một scenario (2:20-3:10)

**Hình:** mở:

- [`data/scenarios/B6_custom_namespace_ops/repository.json`](../data/scenarios/B6_custom_namespace_ops/repository.json)
- [`data/scenarios/B6_custom_namespace_ops/wmi_activity.jsonl`](../data/scenarios/B6_custom_namespace_ops/wmi_activity.jsonl)
- [`data/scenarios/B6_custom_namespace_ops/ground_truth.json`](../data/scenarios/B6_custom_namespace_ops/ground_truth.json)

**Lời thoại:**

> "B6 là một benign hard negative: operations probe trong `root\OpsMonitoring`.
> Repository có filter, consumer và binding. Event 5861 chứa nguyên definition
> của filter và consumer, nên detector có thể dựng lại subscription từ log nếu
> không query được repository. Ground truth ghi label 0 và lý do nghiệp vụ."

### Cảnh 4 - Detector trên B6 (3:10-4:00)

**Thao tác:**

```bash
python3 -m detector.cli scan --scenario data/scenarios/B6_custom_namespace_ops
```

**Kỳ vọng:** `BENIGN 39/100`.

**Lời thoại:**

> "Detector chấm 39 điểm, dưới ngưỡng triage 40 nên là benign. Bốn rule khớp:
> R07 sensitive WQL 15 điểm, R05 user-writable path 10, R01 LogFile consumer 8,
> R11 custom namespace 6. Đây là hard negative sát ngưỡng: nếu hạ ngưỡng xuống
> 35, B6 sẽ thành false positive."

### Cảnh 5 - Detector trên M8 (4:00-4:50)

**Thao tác:**

```bash
python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone
```

**Kỳ vọng:** `MALICIOUS 100/100`; `allowlisted` không được dùng.

**Lời thoại:**

> "M8 là allow-list clone: dùng đúng tên `SCM Event Log Filter` và `SCM Event
> Log Consumer` của Windows, nhưng consumer là ActiveScript, query process
> creation và payload ghi marker. Detector chấm 100 và không allow-list, chứng
> minh allow-list không chỉ so tên."

**Ghi chú critical override (nếu muốn chiếu thêm):**

```bash
python3 -m detector.cli scan --scenario data/scenarios/M21_timer_msiexec
```

Kỳ vọng: `policy: CRITICAL OVERRIDE (blocked=true)` và score 100 dù tổng
weight thô chỉ 75. Giải thích: R03 network retrieval trong consumer thực thi
là tín hiệu high-confidence, không bị pha loãng bởi tổng điểm; đây là policy
cho EDR/SOAR, không phải process kill.

### Cảnh 6 - Event-only (4:50-5:30)

**Thao tác:**

```bash
python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone --source events
```

**Kỳ vọng:** vẫn `MALICIOUS 100/100`.

**Lời thoại:**

> "Đây là chế độ chỉ dùng event log 5861. Kết quả vẫn 100 vì message 5861 chứa
> đủ filter và consumer. Đây là lý do detector vẫn hoạt động khi repository
> không truy cập được."

### Cảnh 7 - Toàn dataset (5:30-6:30)

**Thao tác:**

```bash
python3 -m detector.cli scan --dataset data/scenarios | tail -3
cat reports/confusion_matrix.csv
```

**Kỳ vọng:**

```text
summary: 39/40 scenarios classified correctly (threshold malicious>=60)
strict,23,0,16,1,1.0,0.9583,0.9787,0.0
triage,24,0,16,0,1.0,1.0,1.0,0.0
```

**Lời thoại:**

> "Trên 40 scenario, strict đúng 39/40: 23 true positive, 0 false positive,
> 16 true negative, 1 false negative. Precision 1.000, recall 0.958, F1 0.979,
> FPR 0. Triage bắt đủ 24/24 vì M6 low-noise 50 điểm được đẩy sang suspicious.
> False negative duy nhất ở strict là M6 — đây là giới hạn đã biết của
> static-only khi attacker dùng SYSTEM, tên trung tính và mất telemetry."

### Cảnh 8 - Threshold trade-off (6:30-7:10)

**Thao tác:**

```bash
python3 -m detector.cli scan --dataset data/scenarios --malicious-threshold 35 | tail -1
```

**Kỳ vọng:** `36/40` (4 FP: B4, B6, B14, B15).

**Lời thoại:**

> "Hạ ngưỡng xuống 35, recall vẫn 1.0 nhưng có 4 false positive: B4, B14, B15
> đều 35 điểm và B6 39 điểm. Đó là lý do ngưỡng 40 được chọn: giữ FPR 0 trên
> tập này, chấp nhận M6 vào triage. Đây là trade-off định lượng, không phải
> chọn cảm tính."

### Cảnh 9 - Validation (7:10-8:10)

**Hình:** mở [`reports/validation.json`](../reports/validation.json) hoặc
[`reports/evaluation-report.md`](../reports/evaluation-report.md) mục validation.

**Lời thoại:**

> "Báo cáo có bốn kiểm chứng bổ sung. Bootstrap 2000 lần cho strict recall
> 0.857-1.000, cho thấy N=40 vẫn còn bất định. Rule ablation: bỏ R01 hoặc R04
> làm recall giảm rõ nhất. Perturbation đổi tên/path/SID/namespace/telemetry;
> đổi tên làm strict recall còn 0.917 nhưng triage vẫn 1.000. External
> validation trên VM thật, host thật và PoC render đạt TP=7, FP=0, TN=1.
> Đây là các kiểm chứng không dùng để chọn weight."

### Cảnh 10 - Reproducibility (8:10-8:50)

**Thao tác:**

```bash
./scripts/run_all.sh
git status --short
python3 scripts/update_checksums.py --check
```

**Kỳ vọng:**

- 40 scenario, strict F1 0.979, 56 test pass.
- `git status --short` rỗng.
- `checksums ok (82 files)`.

**Lời thoại:**

> "Pipeline sinh dataset, cập nhật checksum, đánh giá và chạy 56 test. Sau khi
> chạy lại, `git status` phải rỗng: dataset và report tái lập byte-for-byte.
> Checksum 82 file telemetry cũng được kiểm tra tự động. Đây là bằng chứng
> tái lập cho rubric D."

### Cảnh 11 - Kết (8:50-9:10)

**Hình:** slide rubric:

```text
B: 24 biến thể + 16 benign, trade-off
C: 14 rule, 6 lớp, ablation
D: metrics, validation, reproducibility
```

**Lời thoại:**

> "Tóm lại: dataset 40 scenario có provenance rõ ràng, detector giải thích được
> từng điểm, kết quả strict/triage và trade-off ngưỡng được đo, và toàn bộ
> pipeline tái lập được. Đây là các minh chứng cho rubric B, C và D."

---

## 2. Lệnh copy nhanh (dán vào terminal)

```bash
cd /mnt/d/D12-WMI-Persistence-Detection

python3 - <<'PY'
import json
m = json.load(open("data/manifest.json"))
print("scenarios:", m["scenarios"])
print("benign:", m["benign"], "malicious:", m["malicious"])
print("variants:", ", ".join(m["variants"]))
PY

python3 -m detector.cli scan --scenario data/scenarios/B6_custom_namespace_ops
python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone
python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone --source events
python3 -m detector.cli scan --dataset data/scenarios | tail -3
cat reports/confusion_matrix.csv
python3 -m detector.cli scan --dataset data/scenarios --malicious-threshold 35 | tail -1

./scripts/run_all.sh
git status --short
python3 scripts/update_checksums.py --check
```

---

## 3. Phương án dự phòng

| Sự cố | Xử lý khi đang quay |
|---|---|
| `ModuleNotFoundError` | `cd` về root repo; `conftest.py` thêm root vào path |
| `no scenarios` | Chạy `python3 -m simulator.generate_dataset --out data/scenarios` |
| CLI in quá dài | Dùng `| tail -3` hoặc mở `reports/evaluation-report.md` |
| `run_all.sh` làm đổi file | Không hoảng; chạy lại `git status`; nếu vẫn đổi, dừng và kiểm tra môi trường |
| Không có `jq` | Dùng `python3 -m json.tool` hoặc `python3 -c` |
| Muốn quay M6 FN | Chạy `scan --scenario data/scenarios/M6_stealth_low_noise`; giải thích 50 điểm |

---

## 4. Sau khi quay

- [ ] `git status --short` rỗng.
- [ ] `python3 -m pytest -q` pass 56.
- [ ] Không lộ thông tin cá nhân trong terminal (hostname, path user).
- [ ] Lưu file: `D12-dataset-detector-demo.mp4`.
- [ ] Nếu có chèn slide, kiểm tra số liệu khớp `reports/metrics.json`.

---

## 5. Lời thoại liền mạch (nếu muốn đọc liền)

> "Dataset có 40 scenario: 16 benign và 24 malicious, với 24 biến thể. Nó có ba
> lớp nguồn: export read-only thật từ host Windows 11 ở `data/live`, hai lần
> chạy PoC thật trong VM ở `reports/vm-live`, và phần còn lại do simulator sinh
> deterministic. B1 là bản chuẩn hóa của object SCM thật, không phải malware
> thật. B6 là hard negative 39 điểm: R07, R05, R01, R11. M8 là allow-list clone
> 100 điểm vì dùng tên built-in nhưng khác class/query. Trên toàn dataset,
> strict đúng 39/40: 23 TP, 0 FP, 16 TN, 1 FN là M6; triage bắt đủ 24/24.
> Hạ ngưỡng xuống 35 làm 4 benign thành false positive, nên 40 là ngưỡng hợp lý.
> Validation gồm bootstrap CI, ablation, perturbation và external validation.
> Cuối cùng pipeline tái lập được: 56 test pass, checksum OK và git sạch."
