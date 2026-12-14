# 08 - Kịch bản quay clip PoC (thuần PoC)

**Mục tiêu clip:** chứng minh PoC **chạy thật** trong VM snapshot, tạo đủ
filter/consumer/binding, marker xuất hiện, có event 5861, có evidence JSON,
cleanup sạch và có bằng chứng persistence qua reboot.

**Thời lượng mục tiêu:** 5-6 phút.
**Độ phân giải:** 1920x1080, 30 fps.
**Công cụ:** OBS + micro; cursor highlight; font PowerShell 20-22.

> Clip này **chỉ quay PoC**. Không quay detector, dataset hay rubric trong cùng
> clip — các phần đó đã có clip riêng ở [`docs/09`](09-kich-ban-demo-dataset.md).

---

## 0. Vì sao chạy thẳng, không dry-run trong clip?

`-DryRun` chỉ in cấu hình, **không gọi `Set-WmiInstance`**, nên `created=[]`.
Nó hữu ích để test variant trước khi chạy, nhưng **không tạo bằng chứng thật**.

Trong clip này:

- **Không quay dry-run.** Nếu muốn kiểm tra, chạy dry-run **trước khi bấm
  record**, xong xóa file demo.
- **Quay `Create` trực tiếp** trong VM có snapshot.
- An toàn vì: VM guard, snapshot `clean-baseline`, prefix `NT230_D12_`, cleanup
  tự động, và rollback sau khi quay.

Nếu bạn muốn giữ dry-run để giải thích an toàn, hãy quay nó thành **clip phụ 30
giây**, không trộn vào clip PoC chính.

---

## 1. Chuẩn bị trước khi quay (off-camera)

- [ ] VM `NT230-D12-WinLab` ở snapshot `clean-baseline`, đã poweroff.
- [ ] Copy repo vào VM: `C:\NT230\D12-WMI-Persistence-Detection`.
- [ ] PowerShell 5.1, Guest Additions 7.0.26, đã đăng nhập trước khi quay.
- [ ] Test trước toàn bộ lệnh dưới đây, sau đó cleanup + restore snapshot.
- [ ] Xóa marker/object cũ:
  ```powershell
  Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
  .\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Remove
  ```
- [ ] Kiểm tra rỗng:
  ```powershell
  Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
    Where-Object Name -like 'NT230_D12_*'
  ```
- [ ] Đặt font 20-22, cửa sổ 1280x800, tắt notification.
- [ ] Đặt tên file: `D12-PoC-V1-thuan.mp4`.

> Không quay màn hình nhập password. Không chạy `Create` trên laptop vật lý.

---

## 2. Storyboard

| Thời gian | Cảnh | Bằng chứng phải thấy |
|---:|---|---|
| 0:00-0:20 | Mở đầu | Title D12 / T1546.003 |
| 0:20-0:50 | VM guard | `VirtualBox`, snapshot context |
| 0:50-2:10 | Chạy Create trực tiếp | Timeline tạo object + marker |
| 2:10-3:10 | Kiểm tra object | 1 filter, 1 consumer, 1 binding |
| 3:10-3:50 | 5861 + collector | Event 5861, repository counts |
| 3:50-4:20 | Cleanup | `removed=4`, kiểm tra rỗng |
| 4:20-5:00 | Rebooting evidence | Object sống qua reboot, marker tạo lại |
| 5:00-5:20 | Kết + rollback | Snapshot restore, poweroff |

### Cảnh 0 - Mở đầu (0:00-0:20)

**Hình:** slide:

```text
D12 - WMI Event Subscription Persistence
T1546.003 - PoC V1 (run directly in snapshot VM)
```

**Lời thoại:**

> "Đây là clip PoC thuần: mình chạy trực tiếp variant V1 trong VM Windows 10 có
> snapshot, không dùng dry-run. Mục tiêu là tạo permanent WMI subscription, ghi
> marker text, rồi thu bằng chứng và cleanup."

### Cảnh 1 - Xác nhận VM (0:20-0:50)

**Thao tác:**

```powershell
cd C:\NT230\D12-WMI-Persistence-Detection
Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model
```

**Kỳ vọng:**

```text
Manufacturer : innotek GmbH
Model        : VirtualBox
```

**Lời thoại:**

> "Đây là VirtualBox, không phải laptop vật lý. Script có VM guard; nếu không
> phát hiện hypervisor, nó từ chối tạo object. Mình đang ở snapshot sạch và sẽ
> rollback sau khi quay."

### Cảnh 2 - Chạy Create trực tiếp (0:50-2:10)

**Thao tác:**

```powershell
Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -WaitForMarker -Keep `
  -EvidencePath .\reports\poc-v1-thuan.json
Get-Content C:\Users\Public\nt230_d12_marker.txt
```

**Kỳ vọng:**

```text
[+] timer-created          NT230D12TimerV1 interval=15000ms
[+] subscription-created   NT230_D12_V1_Filter -> CommandLineEventConsumer:...
[+] marker-check           C:\Users\Public\nt230_d12_marker.txt seen=True
NT230-D12-MARKER
```

**Lời thoại:**

> "Mình chạy thẳng `Create` với `-Keep` để giữ object lại lấy bằng chứng. Timer
> 15 giây; consumer CommandLine chạy `cmd.exe /c echo` ghi marker. Marker xuất
> hiện sau khoảng 20 giây. Đây là execution thật, nhưng payload chỉ là text
> marker."

**Nếu marker chưa thấy:** tăng `-TimeoutSeconds 120`; kiểm tra
`EventNamespace = root\default`; không cắt cảnh.

### Cảnh 3 - Kiểm tra ba object (2:10-3:10)

**Thao tác:**

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Where-Object Name -like 'NT230_D12_*' |
  Format-List Name, Query, EventNamespace
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer |
  Where-Object Name -like 'NT230_D12_*' |
  Format-List Name, __CLASS
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
  Where-Object { "$($_.Filter)" -like '*NT230_D12_*' } |
  Format-List Filter, Consumer
```

**Kỳ vọng:** đúng 1 filter, 1 consumer, 1 binding.

**Lời thoại:**

> "Đây là ba object của một permanent subscription. Filter nằm trong
> `root\subscription`, nhưng `EventNamespace` là `root\default` vì
> `__TimerEvent` được phục vụ từ đó. Binding nối filter với consumer."

### Cảnh 4 - Event 5861 + evidence JSON + collector (3:10-3:50)

**Thao tác:**

```powershell
Get-WinEvent -LogName Microsoft-Windows-WMI-Activity/Operational -MaxEvents 100 |
  Where-Object Id -eq 5861 |
  Select-Object -First 1 TimeCreated, Message |
  Format-List

$e = Get-Content .\reports\poc-v1-thuan.json -Raw | ConvertFrom-Json
$e | Select-Object variant, action, marker_seen, cleanup, verdict
$e.timeline | Format-Table time, step, detail -AutoSize

.\collector\Collect-WmiSubscriptions.ps1 -OutputPath .\reports\demo-repository.json
$r = Get-Content .\reports\demo-repository.json -Raw | ConvertFrom-Json
"filters=$($r.filters.Count) consumers=$($r.consumers.Count) bindings=$($r.bindings.Count)"
```

**Lời thoại:**

> "Đây là event 5861: nó chứa nguyên definition của filter và consumer. Evidence
> JSON có timeline, `marker_seen`, trạng thái cleanup và verdict. Collector
> read-only xác nhận repository có đúng 1 filter, 1 consumer, 1 binding. Đây là
> bằng chứng độc lập, không chỉ là output của script."

### Cảnh 5 - Cleanup (3:50-4:20)

**Thao tác:**

```powershell
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Remove
Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Where-Object Name -like 'NT230_D12_*'
```

**Kỳ vọng:** `removed=4`; lệnh kiểm tra không trả về gì; marker cũng bị xóa.

**Lời thoại:**

> "Cleanup xóa filter, consumer, binding và timer. Lệnh kiểm tra cuối không còn
> object nào, nên không để lại persistence sau demo."

### Cảnh 6 - Bằng chứng reboot (4:20-5:00)

**Hình:** mở file (trên host hoặc VM):

```text
reports/vm-live/reboot/summary.json
reports/vm-live/reboot/marker-after-reboot.txt
reports/vm-live/reboot/objects-after-reboot.txt
```

**Lời thoại:**

> "Đây là bằng chứng từ lần chạy reboot trước đó. V1 được tạo với `-Keep`, marker
> bị xóa trước khi reboot. Sau khi boot lại, repository vẫn còn 1 filter,
> 1 consumer, 1 binding; timer tạo lại marker lúc 14:12:15Z, sau boot
> 14:11:14Z. Cleanup xóa 4 object và snapshot được restore. Đây là persistence
> thật, không chỉ là object lúc tạo."

**Nếu muốn quay live:** dùng
[`scripts/vm/Reboot-Persistence-Test.ps1`](../scripts/vm/Reboot-Persistence-Test.ps1),
nhưng clip sẽ dài thêm 60-90 giây. Nếu quay live, ghi rõ "phase Verify" và show
`summary.json` ngay sau khi script chạy.

### Cảnh 7 - Kết và rollback (5:00-5:20)

**Lời thoại:**

> "Tóm lại: PoC chạy trực tiếp trong VM snapshot, tạo đúng ba object, marker
> xuất hiện, event 5861 và collector xác nhận, cleanup sạch, và có bằng chứng
> sống qua reboot. Toàn bộ nằm trong VM; laptop vật lý không tạo object."

**Sau khi ngừng quay:**

```bash
VBoxManage snapshot "NT230-D12-WinLab" restore clean-baseline
VBoxManage discardstate "NT230-D12-WinLab"
```

---

## 3. Checklist bằng chứng phải có trong clip

- [ ] `Manufacturer/Model` = VirtualBox (chứng minh VM).
- [ ] Output `timer-created` + `subscription-created`.
- [ ] Marker `NT230-D12-MARKER` hiển thị.
- [ ] 1 `__EventFilter`, 1 `__EventConsumer`, 1 binding.
- [ ] Event 5861 hiển thị.
- [ ] Evidence JSON: `variant`, `action`, `marker_seen`, `cleanup`, `verdict`,
      `timeline`.
- [ ] Collector: `filters=1 consumers=1 bindings=1`.
- [ ] Cleanup: `removed=4` và kiểm tra rỗng.
- [ ] Reboot evidence: `verdict=persisted`, marker tạo lại sau boot.
- [ ] Rollback snapshot.

---

## 4. Lệnh copy nhanh

```powershell
cd C:\NT230\D12-WMI-Persistence-Detection
Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model

Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -WaitForMarker -Keep `
  -EvidencePath .\reports\poc-v1-thuan.json
Get-Content C:\Users\Public\nt230_d12_marker.txt

Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Where-Object Name -like 'NT230_D12_*' |
  Format-List Name, Query, EventNamespace
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer |
  Where-Object Name -like 'NT230_D12_*' |
  Format-List Name, __CLASS
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
  Where-Object { "$($_.Filter)" -like '*NT230_D12_*' } |
  Format-List Filter, Consumer

Get-WinEvent -LogName Microsoft-Windows-WMI-Activity/Operational -MaxEvents 100 |
  Where-Object Id -eq 5861 |
  Select-Object -First 1 TimeCreated, Message |
  Format-List

$e = Get-Content .\reports\poc-v1-thuan.json -Raw | ConvertFrom-Json
$e | Select-Object variant, action, marker_seen, cleanup, verdict
$e.timeline | Format-Table time, step, detail -AutoSize

.\collector\Collect-WmiSubscriptions.ps1 -OutputPath .\reports\demo-repository.json
$r = Get-Content .\reports\demo-repository.json -Raw | ConvertFrom-Json
"filters=$($r.filters.Count) consumers=$($r.consumers.Count) bindings=$($r.bindings.Count)"

.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Remove
Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Where-Object Name -like 'NT230_D12_*'
```

---

## 5. Phương án dự phòng

| Sự cố | Xử lý |
|---|---|
| Marker chưa thấy | Tăng `-TimeoutSeconds 120`; kiểm tra `root\default` |
| `Access denied` | PowerShell chưa elevated; mở lại elevated rồi quay lại cảnh |
| VM guard từ chối | Đang ở host vật lý — dừng, chuyển vào VM |
| Không có 5861 | Log bị tắt; bật `wevtutil sl ... /e:true`; không fake |
| Collector lỗi | Bỏ cảnh collector, dùng object + 5861 làm bằng chứng chính |
| Cleanup lỗi | Dừng quay, chạy `-Action Remove`, kiểm tra rỗng, rollback snapshot |
| Không muốn chạy live reboot | Dùng evidence có sẵn và nói rõ "lần chạy trước" |

---

## 6. Sau khi quay

- [ ] Chạy `-Action Remove`; kiểm tra không còn `NT230_D12_*`.
- [ ] Restore snapshot `clean-baseline`; `discardstate`; poweroff.
- [ ] Kiểm tra clip không lộ password/hostname cá nhân.
- [ ] Lưu file: `D12-PoC-V1-thuan.mp4`.
- [ ] Nếu có quay dry-run, để riêng clip phụ, không trộn vào clip chính.

---

## 7. Lời thoại liền mạch

> "Đây là clip PoC thuần. Mình chạy trực tiếp V1 trong VM Windows 10 có snapshot.
> Kiểm tra nhanh: đây là VirtualBox, nên guard cho phép chạy. Mình tạo V1 với
> `-WaitForMarker -Keep`; timer 15 giây, consumer CommandLine ghi marker text.
> Marker xuất hiện sau khoảng 20 giây. Repository có đúng 1 filter, 1 consumer,
> 1 binding; event 5861 chứa definition; evidence JSON có timeline và trạng thái
> marker; collector read-only xác nhận đúng counts. Cleanup xóa 4 object và kiểm
> tra rỗng. Bằng chứng reboot cho thấy object sống qua reboot và marker được tạo
> lại. Cuối cùng mình restore snapshot để trả VM về trạng thái sạch. Không có
> dry-run trong clip vì dry-run không tạo object — bằng chứng phải là execution
> thật."
