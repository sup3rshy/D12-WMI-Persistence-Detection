# 00 - Hướng dẫn đọc hiểu & thực hành repo

> Tài liệu onboarding cho người mới mở repo D12. Mục tiêu: sau khi đọc xong, bạn
> hiểu **WMI event subscription là gì**, **detector ra quyết định thế nào**, và
> **tự chạy/tự sửa/tự kiểm chứng** được repo mà không cần hỏi lại tác giả.
>
> Mọi lệnh dưới đây chạy từ **thư mục gốc repo** (nơi có `README.md`):
>
> ```bash
> cd D12-WMI-Persistence-Detection
> pwd   # phải kết thúc bằng /D12-WMI-Persistence-Detection
> ```

---

## 0. Chọn lộ trình

| Bạn có bao nhiêu thời gian? | Làm gì |
|---|---|
| **30 phút** | Đọc mục 1 và 3.1; chạy Lab 0 + Lab 1; mở `reports/evaluation-report.md` |
| **2-3 giờ** | Đọc hết mục 1-3; làm Lab 0-6; đọc `docs/04-evaluation.md` |
| **Chuẩn bị demo/rubric** | Làm Lab 0-4, 7, 9, 10; điền checklist mục 7 |
| **Chỉ có Linux/WSL** | Bỏ qua Lab 7-9 (Windows/VM); dùng evidence có sẵn trong `reports/vm-live/` |

Ba nguyên tắc khi thực hành:

1. **Không sửa trực tiếp repo chính** ở các lab có thay đổi code. Copy sang
   `/tmp` rồi làm, hoặc dùng `git checkout -- <file>` để hoàn tác.
2. **Không chạy PoC Create trên máy vật lý.** PoC chỉ dành cho VM có snapshot.
3. **Số liệu phải sinh lại được.** Nếu sửa dataset/code, chạy lại pipeline và
   test; đừng chỉ sửa tay file trong `reports/`.

---

## 1. Repo giải quyết bài toán gì?

### 1.1 T1546.003 trong 60 giây

Windows WMI eventing cho phép đăng ký một **subscription thường trực** gồm ba
object:

```text
__EventFilter          "khi nào chạy"   (WQL query + EventNamespace)
      |
      |  __FilterToConsumerBinding
      v
__EventConsumer        "chạy cái gì"    (CommandLine / ActiveScript / LogFile / ...)
```

Sau khi tạo, bộ ba này nằm trong WMI repository. Khi điều kiện filter khớp,
WMI service (`WmiPrvSE.exe`) tự gọi consumer — **không cần process của attacker
còn sống**. Đây là lý do nó là kỹ thuật persistence (MITRE T1546.003) và cũng là
lý do phải kiểm chứng qua **reboot**, không chỉ nhìn thấy object lúc tạo.

Repo này gồm hai nửa đối lập nhưng độc lập:

- **PoC** (`poc/`) tạo subscription vô hại để ghi marker text trong VM.
- **Detector** (`detector/`) đọc repository/event log/process telemetry và chấm
  điểm subscription. Detector **không import PoC**; hai bên chỉ chia sẻ schema
  dữ liệu.

### 1.2 Detector trả lời ba câu hỏi

1. **Có permanent subscription nào không?**
   → parse `repository.json`, hoặc dựng lại từ event 5861.
2. **Nó đáng ngờ ở đâu?**
   → 14 rule (R01-R14), mỗi rule trả về `rule / weight / detail`.
3. **Có nên alert không?**
   → cộng điểm, áp allow-list, so ngưỡng 40/60.

### 1.3 Luồng dữ liệu

```text
Windows collector (*.ps1)            simulator/generate_dataset.py
        |                                      |
        v                                      v
data/live/*.json(l)                  data/scenarios/<id>/*.json(l)
        \______________________________________/
                          |
                          v
              detector/parser.py  (join filter-consumer-binding,
                          |         parse 5861, load scenario)
                          v
              detector/rules.py   (R01-R14 -> Evidence)
                          |
                          v
              detector/scoring.py (allow-list + weighted sum + verdict)
                          |
             _____________|______________________
            |                                    |
            v                                    v
   detector/cli.py                     evaluation/evaluate.py
   (con người đọc)                     (metrics, CSV, validation)
```

PoC đóng vòng lặp theo đường khác:

```text
poc/Invoke-WmiSubscription.ps1 -DryRun  ->  reports/poc-dryrun/V*.json
        |
        v  poc/export_variant_repository.py
reports/poc-to-detector/<POC_V*>/       ->  detector.cli scan --dataset ...
```

---

## 2. Bản đồ file: đọc gì trước?

| Ưu tiên | File / thư mục | Vai trò | Đọc khi nào |
|---:|---|---|---|
| 1 | [`README.md`](../README.md) | Kết quả chính, quick start, giới hạn | Đầu tiên |
| 1 | [`docs/02-mechanism.md`](02-mechanism.md) | Cơ chế WMI eventing, 3 object, event ID | Muốn hiểu đề tài |
| 2 | [`docs/01-threat-model.md`](01-threat-model.md) | Attacker model, trust boundary, giả định | Muốn hiểu vì sao detect |
| 2 | [`poc/Invoke-WmiSubscription.ps1`](../poc/Invoke-WmiSubscription.ps1) | PoC V1-V5, guard, cleanup, dry-run | Muốn hiểu PoC |
| 3 | [`detector/model.py`](../detector/model.py#L29) | `Evidence`, `Subscription`, `Assessment` | Bắt đầu đọc code |
| 3 | [`detector/parser.py`](../detector/parser.py#L116) | Join repository, parse 5861, load scenario | Hiểu input |
| 3 | [`detector/rules.py`](../detector/rules.py#L96) | 14 rule, mỗi rule một hàm | Hiểu vì sao alert |
| 3 | [`detector/scoring.py`](../detector/scoring.py#L55) | Allow-list, cộng điểm, verdict | Hiểu quyết định |
| 3 | [`detector/cli.py`](../detector/cli.py#L100) | CLI `scan` | Chạy thử |
| 4 | [`simulator/scenario_catalog.py`](../simulator/scenario_catalog.py#L265) | 40 scenario có nhãn | Muốn thêm dữ liệu |
| 4 | [`simulator/generate_dataset.py`](../simulator/generate_dataset.py) | Sinh dataset deterministic | Muốn tái sinh |
| 4 | [`evaluation/evaluate.py`](../evaluation/evaluate.py#L206) | Sinh metrics/CSV/report | Muốn hiểu đánh giá |
| 4 | [`evaluation/validation.py`](../evaluation/validation.py#L56) | Bootstrap, ablation, perturbation, external | Muốn hiểu độ tin cậy |
| 5 | [`tests/`](../tests/) | 56 test: unit, integration, repro, docs | Muốn sửa an toàn |
| 5 | [`docs/03-detection-design.md`](03-detection-design.md) | Bảng rule, scoring, coverage | Tra cứu rule |
| 5 | [`docs/04-evaluation.md`](04-evaluation.md) | Kết quả, threshold, lỗi, validation | Chuẩn bị báo cáo |
| 5 | [`docs/05-reproduction.md`](05-reproduction.md) | Tái lập offline/live/VM | Muốn chạy thật |
| 5 | [`docs/06-safety.md`](06-safety.md) | VM guard, snapshot, cleanup | Trước khi chạy PoC |
| 5 | [`docs/07-dataset-card.md`](07-dataset-card.md) | Provenance, label guide, giới hạn | Trước khi dùng data |
| 6 | [`docs/rubric-mapping.md`](rubric-mapping.md) | Map tiêu chí rubric → minh chứng | Chuẩn bị chấm/demo |
| 6 | [`reports/`](../reports/) | Metrics, CSV, validation, VM evidence | Kiểm chứng số liệu |

**Đừng đọc tuần tự tất cả.** Đọc theo 4 vòng ở mục 3 sẽ nhanh hiểu hơn.

---

## 3. Đọc hiểu theo 4 vòng

### 3.1 Vòng 1 (20-30 phút): cơ chế

Đọc [`docs/02-mechanism.md`](02-mechanism.md) mục 1-4, sau đó trả lời:

1. Ba object của một permanent subscription là gì? Object nào nối hai object còn lại?
2. `EventNamespace` khác `Namespace` ở chỗ nào?
3. `__TimerEvent` được phục vụ từ namespace nào? Vì sao?
4. Event ID 5857/5858/5859/5860/5861 tương ứng giai đoạn nào?
5. Nếu chỉ xóa filter mà để consumer/binding thì chuyện gì xảy ra?

Sau đó đọc [`docs/01-threat-model.md`](01-threat-model.md) mục 3-6 để hiểu:

- Attacker cần quyền gì để tạo subscription?
- Trust boundary nằm ở đâu?
- Vì sao "không thấy process con của WmiPrvSE" không đồng nghĩa "không có execution"?

### 3.2 Vòng 2 (30 phút): PoC

Mở [`poc/Invoke-WmiSubscription.ps1`](../poc/Invoke-WmiSubscription.ps1), đọc
theo thứ tự hàm:

| Hàm / khối | Ý nghĩa |
|---|---|
| `Test-LabVirtualMachine` | Guard: từ chối chạy trên host vật lý |
| `Get-VariantConfig` | Sinh cấu hình V1-V5 (tên, query, consumer, payload) |
| `New-LabSubscription` | Tạo filter → consumer → binding |
| `Wait-Marker` | Poll marker file sau khi tạo |
| `Remove-LabObjects` | Cleanup theo prefix `NT230_D12_` |
| `-DryRun` | Chỉ in cấu hình, **không** gọi `Set-WmiInstance` |

Sau đó mở một file dry-run có sẵn, ví dụ
[`reports/poc-dryrun/V1.json`](../reports/poc-dryrun/V1.json), và đối chiếu:

- `config.EventNamespace` là gì? Có phải `root\default` không?
- `config.Query` có `NumEvents = 1` không? Vì sao đã bỏ?
- `dry_run = true` và `created = []` chứng minh điều gì?

### 3.3 Vòng 3 (45 phút): detector

Đọc theo đúng thứ tự dữ liệu chảy:

```text
model.py -> parser.py -> rules.py -> scoring.py -> cli.py
```

Gợi ý đọc:

1. [`model.py`](../detector/model.py#L29): `Evidence` chỉ là 4 trường; `Subscription.action_text`
   gom các trường consumer có thể chứa payload.
2. [`parser.py`](../detector/parser.py#L116): `subscriptions_from_repository` join
   theo `(namespace, name)`; filter mồ côi/consumer mồ côi vẫn được báo.
3. [`parser.py`](../detector/parser.py#L264): `parse_5861` dựng lại subscription từ
   message event; đây là lý do detector chạy được khi không query được repository.
4. [`rules.py`](../detector/rules.py#L96): mỗi rule là một hàm nhỏ, trả `[]` hoặc
   một `Evidence`. Đọc R01, R04, R05, R07, R09, R10 trước.
5. [`scoring.py`](../detector/scoring.py#L55): allow-list khớp **trước**, nhưng nếu
   có evidence weight >= 20 thì allow-list bị vô hiệu.
6. [`cli.py`](../detector/cli.py#L100): `scan` chỉ là lớp in kết quả.

**Bài tập đọc code:** chạy M8 rồi tự giải thích vì sao score = 100 dù tổng weight
thô là 110. (Gợi ý: `min(100, sum)`.)

### 3.4 Vòng 4 (30 phút): đánh giá

Đọc [`docs/03-detection-design.md`](03-detection-design.md) mục 3 (bảng rule) và
[`docs/04-evaluation.md`](04-evaluation.md) mục 1-4. Sau đó mở:

- [`reports/confusion_matrix.csv`](../reports/confusion_matrix.csv)
- [`reports/per_scenario.csv`](../reports/per_scenario.csv)
- [`reports/threshold_sensitivity.csv`](../reports/threshold_sensitivity.csv)
- [`reports/validation.json`](../reports/validation.json)

Trả lời:

1. Vì sao strict recall = 0.958 nhưng triage recall = 1.000?
2. Vì sao hạ ngưỡng xuống 35 lại tăng FPR?
3. Bootstrap CI nói gì về độ tin cậy với N=40?
4. Ablation cho thấy rule nào thực sự "carry" M6?
5. Perturbation khác external validation ở chỗ nào?

---

## 4. Thực hành

> Các lab được thiết kế để chạy được trên Linux/WSL. Lab 7-9 cần Windows/VM.
> Nếu chỉ đọc code, vẫn nên làm Lab 0-4.

### Lab 0 - Kiểm tra môi trường (5 phút)

```bash
python3 --version          # cần >= 3.11
python3 -m pytest -q       # kỳ vọng: 56 passed
```

Nếu `pytest` báo thiếu package:

```bash
python3 -m pip install pytest
```

Repo **không cần thư viện Python ngoài** để chạy detector/evaluation; chỉ test
cần `pytest`.

### Lab 1 - Chạy pipeline và đọc output (10 phút)

```bash
./scripts/run_all.sh
```

Kỳ vọng (số liệu có thể thay đổi nếu bạn sửa dataset):

```text
[1/5] generating labelled dataset
generated 40 scenarios in data/scenarios
benign=16 malicious=24
...
strict: TP=23 FP=0 TN=16 FN=1 precision=1.000 recall=0.958 f1=0.979 fpr=0.000
triage: TP=24 FP=0 TN=16 FN=0 precision=1.000 recall=1.000 f1=1.000 fpr=0.000
56 passed
```

Mở lần lượt:

| File | Đọc gì |
|---|---|
| [`reports/evaluation-report.md`](../reports/evaluation-report.md) | Bảng tổng, threshold, validation, evidence từng scenario |
| [`reports/per_scenario.csv`](../reports/per_scenario.csv) | Score/verdict/nhãn từng scenario |
| [`reports/confusion_matrix.csv`](../reports/confusion_matrix.csv) | TP/FP/TN/FN, P/R/F1/FPR |
| [`reports/threshold_sensitivity.csv`](../reports/threshold_sensitivity.csv) | Quét ngưỡng 20-100 |
| [`reports/rule_ablation.csv`](../reports/rule_ablation.csv) | Bỏ từng rule thì recall/FPR đổi thế nào |
| [`reports/robustness.csv`](../reports/robustness.csv) | Kết quả perturbation |
| [`reports/validation.json`](../reports/validation.json) | CI + ablation + perturbation + external |

**Tự kiểm tra:** `git status --short` phải rỗng sau khi chạy lại pipeline. Nếu
không, bạn đã làm thay đổi artifact hoặc môi trường không deterministic.

### Lab 2 - Trace điểm bằng tay (15 phút)

Chạy ba scenario:

```bash
python3 -m detector.cli scan --scenario data/scenarios/B6_custom_namespace_ops
python3 -m detector.cli scan --scenario data/scenarios/M6_stealth_low_noise
python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone
```

Điền bảng sau từ output (đừng nhìn đáp án vội):

| Rule | B6 | M6 | M8 |
|---|---:|---:|---:|
| R01 consumer class | ? | ? | ? |
| R04 LOLBin | ? | ? | ? |
| R05 user-writable path | ? | ? | ? |
| R06 scripting host | ? | ? | ? |
| R07 sensitive WQL | ? | ? | ? |
| R08 polling | ? | ? | ? |
| R09 non-SYSTEM creator | ? | ? | ? |
| R10 masquerade | ? | ? | ? |
| R11 custom namespace | ? | ? | ? |
| R13 activation context | ? | ? | ? |
| **Tổng thô** | ? | ? | ? |
| **Score hiển thị** | ? | ? | ? |

Đáp án:

| Rule | B6 | M6 | M8 |
|---|---:|---:|---:|
| R01 | 8 | 25 | 25 |
| R04 | 0 | 15 | 0 |
| R05 | 10 | 10 | 10 |
| R06 | 0 | 0 | 15 |
| R07 | 15 | 0 | 15 |
| R08 | 0 | 0 | 10 |
| R09 | 0 | 0 | 10 |
| R10 | 0 | 0 | 15 |
| R11 | 6 | 0 | 0 |
| R13 | 0 | 0 | 10 |
| **Tổng thô** | **39** | **50** | **110** |
| **Score** | **39** | **50** | **100** (cap) |

Rút ra:

- B6: 39 < 40 → benign, nhưng chỉ kém ngưỡng 1 điểm. Đây là hard negative.
- M6: 50 → `suspicious`, không phải `malicious` ở strict 60.
- M8: 110 bị cap 100; allow-list **không** khớp vì khác class/query.

### Lab 3 - Repository vs event log (15 phút)

Chạy cùng một scenario bằng hai nguồn:

```bash
python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone
python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone --source events
```

Kỳ vọng: cả hai đều `MALICIOUS 100`, evidence gần như giống nhau.

Tự xem message 5861:

```bash
python3 - <<'PY'
import json
from pathlib import Path

path = Path("data/scenarios/M8_allowlist_clone/wmi_activity.jsonl")
with path.open(encoding="utf-8-sig") as handle:
    event = json.loads(handle.readline())
print(event["Message"][:1600])
PY
```

Sau đó parse bằng code:

```bash
python3 - <<'PY'
import json
from pathlib import Path
from detector.parser import parse_5861

with Path("data/scenarios/M8_allowlist_clone/wmi_activity.jsonl").open(encoding="utf-8-sig") as fh:
    message = json.loads(fh.readline())["Message"]
sub = parse_5861(message)[0]
print("filter:", sub.filter_name)
print("consumer:", sub.consumer_class, sub.consumer_name)
print("namespace:", sub.filter_namespace)
print("creator:", sub.creator_sid)
PY
```

**Câu hỏi:** vì sao `--source events` vẫn đủ để chấm điểm? (Vì 5861 chứa nguyên
CIM instance của filter và consumer.)

### Lab 4 - Trade-off ngưỡng (15 phút)

Chạy ba ngưỡng:

```bash
python3 -m detector.cli scan --dataset data/scenarios --malicious-threshold 35
python3 -m detector.cli scan --dataset data/scenarios --malicious-threshold 40
python3 -m detector.cli scan --dataset data/scenarios --malicious-threshold 60
```

Ghi lại `summary` và mở [`reports/threshold_sensitivity.csv`](../reports/threshold_sensitivity.csv).

Kỳ vọng tại 35: B4/B14/B15 (35) và B6 (39) thành malicious → 4 FP, summary 36/40.
Tại 60: M6 (50) là FN → 39/40.

**Tự tính:** với ngưỡng 35, precision và FPR bằng bao nhiêu? Đối chiếu CSV
(TP=9, FP=2, TN=4, FN=0).

### Lab 5 - Thêm một scenario benign (30 phút, làm trên bản copy)

Mục tiêu: hiểu generator và vòng đời dataset. **Làm trên bản copy** để không phá
repo chính:

```bash
cp -a . /tmp/d12-lab
cd /tmp/d12-lab
```

Mở [`simulator/scenario_catalog.py`](../simulator/scenario_catalog.py#L974), thêm
khối sau ngay trước `return scenarios` (sau khối `scenarios.extend(...)`):

```python
    # ------------------------------------------------------------------ B17 (lab-only)
    b7_filter = _filter(
        "Lab Endpoint Inventory",
        "SELECT * FROM __InstanceModificationEvent WITHIN 300 "
        "WHERE TargetInstance ISA 'Win32_ComputerSystem'",
    )
    b7_consumer = _consumer(
        "Lab Endpoint Inventory Log",
        "LogFileEventConsumer",
        {"LogFilePath": r"C:\ProgramData\Inventory\computer.log"},
    )
    scenarios.append(
        {
            "scenario_id": "B17_lab_inventory",
            "label": 0,
            "category": "benign",
            "variant": "B17",
            "description": "Approved inventory: LogFileEventConsumer records computer-system changes.",
            "repository": _repo(
                [b7_filter],
                [b7_consumer],
                [_binding(b7_filter["name"], b7_consumer["name"])],
            ),
            "events": [
                event_5861(
                    b7_filter["name"],
                    b7_consumer["class"],
                    b7_consumer["name"],
                    b7_filter["event_namespace"],
                    b7_filter["query"],
                    b7_consumer["properties"],
                    SID_SYSTEM,
                    USER_SYSTEM,
                )
            ],
            "processes": [],
            "tags": ["hard-negative", "inventory"],
        }
    )
```

Sinh lại và quét:

```bash
python3 -m simulator.generate_dataset --out data/scenarios
python3 -m detector.cli scan --scenario data/scenarios/B17_lab_inventory
```

Kỳ vọng: `BENIGN`, score 33 (R01 8 + R05 10 + R07 15), vì `Win32_ComputerSystem`
là sensitive target.

**Vì sao `pytest` có thể fail?** Vì đây là repo có guard chống drift: checksum
chưa cover B17, manifest/README chưa được regenerate, và test reproducibility sẽ
phát hiện artifact lệch. Đó là hành vi đúng. Nếu muốn biến B17 thành scenario
chính thức, phải chạy `simulator.generate_dataset`, `scripts/update_checksums.py`,
`evaluation.evaluate` và cập nhật README/docs. Bài học: **dataset và test là một
hợp đồng**, không phải file rời.

Dọn bản copy:

```bash
rm -rf /tmp/d12-lab
```

### Lab 6 - Ablation không cần sửa code (15 phút)

Mục tiêu: thấy rule nào thực sự quan trọng. Chạy:

```bash
python3 - <<'PY'
from detector.parser import load_scenario
from detector.scoring import analyze_bundle, load_allowlist

allowlist = load_allowlist()
for name in (
    "B6_custom_namespace_ops",
    "M4_delayed_custom_namespace",
    "M8_allowlist_clone",
):
    bundle = load_scenario(f"data/scenarios/{name}")
    base = analyze_bundle(bundle, allowlist=allowlist)
    ablated = analyze_bundle(bundle, allowlist=allowlist, exclude_rules={"R10"})
    print(
        f"{name:<32} {base['score']:>3} {base['verdict']:<10}"
        f" -> {ablated['score']:>3} {ablated['verdict']}"
    )
PY
```

Kỳ vọng:

```text
B6_custom_namespace_ops           39 benign     ->  39 benign
M4_delayed_custom_namespace       71 malicious  ->  56 suspicious
M8_allowlist_clone               100 malicious  ->  95 malicious
```

Đối chiếu [`reports/rule_ablation.csv`](../reports/rule_ablation.csv): R10 làm
M6 rơi khỏi strict nhưng không làm rơi triage. Đây là lý do báo cáo có ablation
thay vì chỉ khoe F1.

### Lab 7 - PoC dry-run trên Windows (15 phút, an toàn)

**Không tạo object nào.** Chạy trong PowerShell trên Windows (không cần elevated,
vì `-DryRun` được thiết kế để bỏ qua guard):

```powershell
cd D:\NT230\D12-WMI-Persistence-Detection
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -DryRun `
  -EvidencePath .\reports\poc-dryrun\V1-new.json
```

Mở file JSON và kiểm tra:

- `dry_run: true`
- `created: []`
- `config.EventNamespace` = `root\default`
- `config.ConsumerClass` = `CommandLineEventConsumer`
- `config.Query` không còn `NumEvents = 1`

Sau khi xem xong, xóa file vừa tạo để không làm bẩn repo:

```powershell
Remove-Item .\reports\poc-dryrun\V1-new.json
```

Nếu không có Windows, đọc file có sẵn
[`reports/poc-dryrun/V1.json`](../reports/poc-dryrun/V1.json) và làm bài tập
đối chiếu tương tự.

### Lab 8 - Live collection read-only (15 phút, Windows/WSL)

Chỉ đọc, không tạo object. Chạy:

```bash
./scripts/run_live.sh
```

Script gọi hai collector rồi quét cả repository và event-only. Kỳ vọng trên máy
sạch:

```text
detector (repository): BENIGN score=0
detector (events only): BENIGN score=0
```

Lưu ý: script ghi đè `data/live/*` và `reports/live-scan.*`. Nếu muốn giữ
evidence gốc, chạy trên bản copy hoặc backup trước.

Nếu không có Windows, đọc kết quả có sẵn:
[`reports/live-scan.txt`](../reports/live-scan.txt),
[`data/live/repository.json`](../data/live/repository.json).

### Lab 9 - VM persistence + reboot (60-90 phút, nâng cao)

Chỉ làm khi có **VM Windows dùng một lần** và snapshot. Đọc trước:

- [`docs/05-reproduction.md`](05-reproduction.md) mục 2-3
- [`docs/06-safety.md`](06-safety.md) mục 1b-1c

Quy trình tóm tắt:

1. Copy `Invoke-WmiSubscription.ps1`, hai collector và
   `scripts/vm/Reboot-Persistence-Test.ps1`, `run-create.cmd`, `run-verify.cmd`
   vào `C:\NT230` trong VM.
2. Mở **elevated** console trong VM, chạy `C:\NT230\run-create.cmd`.
   Script tạo V1 `-Keep`, xóa marker, rồi reboot.
3. Sau khi VM boot lại, chạy `C:\NT230\run-verify.cmd`.
   Script chờ marker, đọc object, collect repository/events, cleanup và ghi
   `C:\NT230\reboot-evidence\summary.json`.
4. Copy evidence về `reports/vm-live/reboot/` và chạy detector:
   ```bash
   python3 -m detector.cli scan --scenario reports/vm-live/reboot
   ```
5. Rollback:
   ```bash
   VBoxManage snapshot "NT230-D12-WinLab" restore clean-baseline
   VBoxManage discardstate "NT230-D12-WinLab"
   ```

Kỳ vọng:

```text
last_boot_utc = 2026-11-18T14:11:14Z
marker_created_utc = 2026-11-18T14:12:15Z
objects after reboot: filters=1 consumers=1 bindings=1
cleanup: removed=4
verdict: persisted
detector: MALICIOUS 60/100
```

Nếu không có VM, đọc evidence có sẵn:
[`reports/vm-live/reboot/summary.json`](../reports/vm-live/reboot/summary.json),
[`marker-after-reboot.txt`](../reports/vm-live/reboot/marker-after-reboot.txt),
[`detector-scan.txt`](../reports/vm-live/reboot/detector-scan.txt).

> **Tuyệt đối không** chạy `Create` trên laptop vật lý, kể cả với `-Force`.
> `-Force` chỉ dành cho VM dùng một lần; xem [`docs/06-safety.md`](06-safety.md).

### Lab 10 - Tái lập và CI (10 phút)

```bash
./scripts/run_all.sh
git status --short                    # kỳ vọng: rỗng
python3 scripts/update_checksums.py --check
python3 -m pytest -q tests/test_reproducibility.py
```

Giải thích:

- `run_all.sh` sinh dataset → checksum → evaluate/validation → test.
- `tests/test_reproducibility.py` chạy lại generator/evaluate trong thư mục tạm
  và so **byte-for-byte** với artifact đã commit.
- `tests/test_docs.py` kiểm tra link nội bộ và bảng metrics trong README khớp
  `reports/metrics.json`.
- CI [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) chạy pytest trên
  Python 3.11/3.12, reproducibility và detector smoke test.

---

## 5. Đọc report và debug

### 5.1 Bản đồ report

| File | Trả lời câu hỏi |
|---|---|
| `reports/metrics.json` | Toàn bộ kết quả + evidence từng scenario |
| `reports/confusion_matrix.csv` | Strict/triage có bao nhiêu TP/FP/TN/FN? |
| `reports/per_scenario.csv` | Scenario nào score bao nhiêu, đúng/sai? |
| `reports/threshold_sensitivity.csv` | Đổi ngưỡng thì precision/recall/FPR đổi thế nào? |
| `reports/rule_ablation.csv` | Bỏ rule nào làm mất detection? |
| `reports/robustness.csv` | Đổi tên/path/SID/namespace/telemetry thì sao? |
| `reports/validation.json` | CI, ablation, perturbation, external validation |
| `reports/alerts.json` | Alert + evidence, dùng cho SOAR/triage |
| `reports/evaluation-report.md` | Bản đọc nhanh cho người chấm |
| `reports/poc-dryrun/` | Cấu hình V1-V5, không tạo object |
| `reports/vm-live/` | Bằng chứng chạy thật + reboot |

### 5.2 Lỗi thường gặp

| Triệu chứng | Nguyên nhân | Cách xử lý |
|---|---|---|
| `ModuleNotFoundError: detector` | Chạy sai thư mục | `cd` về root repo; `conftest.py` thêm root vào `sys.path` |
| `no scenarios in data/scenarios` | Chưa sinh dataset | `python3 -m simulator.generate_dataset --out data/scenarios` |
| `no scenarios found in ...` | Truyền `--dataset` vào thư mục không có `ground_truth.json` | Dùng đúng `data/scenarios` hoặc `--scenario <một thư mục>` |
| `pytest` fail ở `test_cli_dataset_report` | Vừa thêm/bớt scenario | Cập nhật test hoặc làm lab trên bản copy |
| `test_checksums_are_current` fail | Sửa dataset nhưng chưa cập nhật checksum | `python3 scripts/update_checksums.py` |
| `VM guard: this host does not look like a virtual machine` | Đang chạy trên host vật lý | Chuyển vào VM; **không** dùng `-Force` trên máy thật |
| `Access denied` khi tạo object | PowerShell không elevated | Chạy elevated trong VM |
| Marker không xuất hiện | Timer chưa fire / sai `EventNamespace` | Chờ thêm; kiểm tra `root\default`; xem `-TimeoutSeconds` |
| Detector không thấy V4 | Collector không quét `root\NT230Lab` | Thêm namespace vào `-Namespace` |
| 5861 không có | WMI-Activity log bị tắt/xóa | `wevtutil sl Microsoft-Windows-WMI-Activity/Operational /e:true` |

### 5.3 Sửa gì thì chạy gì?

| Bạn sửa | Chạy tối thiểu |
|---|---|
| `detector/*.py` | `python3 -m pytest -q tests/test_detector.py tests/test_rules.py tests/test_parser.py` |
| `simulator/scenario_catalog.py` | regenerate dataset + `pytest -q` + `update_checksums.py` |
| `evaluation/*.py` | `python3 -m evaluation.evaluate` + `pytest -q tests/test_metrics.py tests/test_reproducibility.py` |
| `README.md` / `docs/*.md` | `pytest -q tests/test_docs.py` |
| `poc/Invoke-WmiSubscription.ps1` | `pytest -q tests/test_poc_timer_config.py tests/test_poc_bridge.py`; syntax check bằng PowerShell |
| Bất kỳ thay đổi nào | `./scripts/run_all.sh` trước khi commit |

---

## 6. Câu hỏi ôn tập

1. Vì sao `__TimerEvent` phải dùng `EventNamespace = root\default`?
2. `Namespace` và `EventNamespace` của một filter khác nhau ở đâu?
3. `__FilterToConsumerBinding` làm gì? Nếu thiếu binding thì detector báo gì?
4. Vì sao M6 là false negative ở strict nhưng vẫn được bắt ở triage?
5. Vì sao B6 (39 điểm) quan trọng khi chọn ngưỡng 40?
6. Allow-list khớp những trường nào? Khi nào allow-list bị vô hiệu?
7. Ở chế độ event-only, `User` của 5861 là gì? `CreatorSID` là gì? Vì sao phải tách?
8. R14 cần dữ liệu gì? Vì sao lần chạy VM thật không có R14?
9. Precision và FPR khác nhau thế nào? Với ngưỡng 35, FPR bằng bao nhiêu?
10. Perturbation cho thấy điểm yếu nào của detector rule-based?

**Đáp án ngắn:**

| # | Đáp án |
|---:|---|
| 1 | `__IntervalTimerInstruction`/`__TimerEvent` được phục vụ từ `root\default`; đặt `root\cimv2` sẽ không nhận event |
| 2 | `Namespace` là nơi lưu object filter/consumer; `EventNamespace` là nơi lớp event được theo dõi |
| 3 | Binding nối filter với consumer; thiếu binding → R12 "dangling" |
| 4 | M6 chỉ còn R01+R04+R05 = 50; 40 <= 50 < 60 nên là suspicious, không phải malicious |
| 5 | B6 = 39, sát ngưỡng; hạ 40→35 sẽ có thêm B4/B6 false positive |
| 6 | filter name/namespace, consumer name/class/namespace, query, event namespace, CreatorSID; bị vô hiệu nếu có evidence weight >= 20 |
| 7 | `User` là account kích hoạt consumer; `CreatorSID` là chủ sở hữu object; tách để R09 không báo sai SYSTEM |
| 8 | Cần process telemetry (Sysmon/EDR) có `ParentImage = WmiPrvSE.exe`; VM run không bật Sysmon nên R14 vắng |
| 9 | Precision = TP/(TP+FP); FPR = FP/(FP+TN); ngưỡng 35 cho TP=24, FP=4, TN=12 → FPR=0.250 |
| 10 | Rule dựa tên/path/principal dễ bị né; strict recall giảm khi đổi tên, triage vẫn bắt; đổi principal benign làm tăng triage FPR |

---

## 7. Checklist chuẩn bị demo/rubric

### A - Cơ chế và PoC

- [ ] Giải thích được 3 object + binding bằng lời của mình.
- [ ] Chỉ ra `Test-LabVirtualMachine`, `-DryRun`, `Remove-LabObjects` trong PoC.
- [ ] Mở `reports/poc-dryrun/V1.json` và giải thích `dry_run/created/config`.
- [ ] Mở `reports/vm-live/out/` và `reports/vm-live/reboot/`, kể đúng timeline.
- [ ] Nói rõ: PoC không chạy Create trên host vật lý; VM có snapshot + rollback.

### B - Biến thể/evasion

- [ ] Kể được V1-V24 thay đổi gì và score tương ứng.
- [ ] Giải thích V6 vì sao 50 điểm.
- [ ] Giải thích B4/B6 hard negative và trade-off ngưỡng 35/40/60.
- [ ] Mở `reports/robustness.csv` và nói được family nào làm strict recall giảm.

### C - Detector

- [ ] Trace M8: R01/R05/R06/R07/R08/R09/R10/R13 → 110 → cap 100.
- [ ] Giải thích allow-list exact match + điều kiện evidence >= 20.
- [ ] Phân biệt repository mode và event-only mode; chỉ ra `parse_5861`.
- [ ] Mở `reports/rule_ablation.csv`, nói R01/R04/R10 ảnh hưởng gì.
- [ ] Nêu được false positive/false negative và cách xử lý (triage, allow-list, Sysmon).

### D - Đánh giá/tái lập/an toàn

- [ ] Đọc đúng strict/triage và giải thích `predicted` chỉ tính malicious.
- [ ] Chạy `./scripts/run_all.sh`, `pytest`, `update_checksums.py --check`.
- [ ] Chứng minh `git status` sạch sau khi chạy lại.
- [ ] Mở `docs/06-safety.md`, nói VM guard/cleanup/rollback.
- [ ] Nêu giới hạn: N=40, CI rộng, một phiên bản Windows, M7 mô phỏng MOF.

---

## 8. Cheat sheet

### Lệnh thường dùng

```bash
# Pipeline đầy đủ
./scripts/run_all.sh

# Sinh dataset / đánh giá riêng
python3 -m simulator.generate_dataset --out data/scenarios
python3 -m evaluation.evaluate

# Quét
python3 -m detector.cli scan --scenario data/scenarios/M2_activescript_masquerade
python3 -m detector.cli scan --dataset data/scenarios
python3 -m detector.cli scan --scenario data/live --source events
python3 -m detector.cli scan --scenario reports/vm-live/reboot

# Xuất JSON/CSV + gate CI
python3 -m detector.cli scan --dataset data/scenarios \
  --json-out /tmp/alerts.json --csv-out /tmp/per_scenario.csv --fail-on-malicious

# PoC -> detector (không tạo object)
python3 -m poc.export_variant_repository
python3 -m detector.cli scan --dataset reports/poc-to-detector

# Kiểm tra
python3 -m pytest -q
python3 scripts/update_checksums.py --check
```

### Event ID WMI-Activity

| ID | Ý nghĩa |
|---:|---|
| 5857 | WMI provider started |
| 5858 | WMI operation (query/exec) |
| 5859 | Permanent event filter activated |
| 5860 | Permanent event consumer activated |
| 5861 | Permanent subscription registered (chứa full filter/consumer) |

### Rule weight (rút gọn)

| Rule | Weight | Tín hiệu |
|---|---:|---|
| R01 | 25 / 8 / 10 / 5 | Consumer class (CommandLine/ActiveScript, LogFile, SMTP, NTEventLog) |
| R02 | 25 | Encoded/obfuscated action |
| R03 | 30 | Network retrieval |
| R04 | 15 | LOLBin / command interpreter |
| R05 | 10 | User-writable path |
| R06 | 15 | Scripting host abuse |
| R07 | 15 | Sensitive WQL target |
| R08 | 10 / 6 | `WITHIN <= 5` / `<= 60` |
| R09 | 10 | Non-SYSTEM creator |
| R10 | 15 | Name masquerade |
| R11 | 6 + 6 | Non-default filter/event namespace |
| R12 | 10 / 5 | Dangling / multi-consumer |
| R13 | 10 / 4 | User activation / missing 5861 |
| R14 | 20 | Suspicious WmiPrvSE child |

### Ngưỡng và quyết định

```python
score = min(100, sum(evidence.weight))
# allow-list khớp exact + không có evidence weight >= 20 -> 0/benign
>= 60 -> malicious
>= 40 -> suspicious
<  40 -> benign
```

---

## 9. Đọc tiếp

- Muốn hiểu sâu cơ chế: [`docs/02-mechanism.md`](02-mechanism.md)
- Muốn hiểu từng rule: [`docs/03-detection-design.md`](03-detection-design.md)
- Muốn hiểu số liệu/CI/ablation: [`docs/04-evaluation.md`](04-evaluation.md)
- Muốn chạy VM: [`docs/05-reproduction.md`](05-reproduction.md)
- Muốn biết giới hạn: [`docs/07-dataset-card.md`](07-dataset-card.md) mục 7
- Muốn map rubric: [`docs/rubric-mapping.md`](rubric-mapping.md)
- Muốn quay clip PoC thuần (chạy trực tiếp, show bằng chứng): [`docs/08-kich-ban-demo-poc.md`](08-kich-ban-demo-poc.md)
- Muốn quay clip dataset/detector: [`docs/09-kich-ban-demo-dataset.md`](09-kich-ban-demo-dataset.md)
