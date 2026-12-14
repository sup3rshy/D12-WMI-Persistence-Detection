# 08 - Kịch bản quay clip PoC

**Mục tiêu clip:** chứng minh PoC T1546.003 chạy thật trong VM snapshot, tạo
filter/consumer/binding, marker xuất hiện, cleanup sạch, và có bằng chứng
persistence qua reboot.

**Thời lượng mục tiêu:** 6-8 phút.  
**Độ phân giải:** 1920x1080, 30 fps.  
**Công cụ gợi ý:** OBS Studio + micro; bật cursor highlight và zoom nhẹ khi gõ lệnh.

> **Tuyệt đối không** quay màn hình nhập password. Đăng nhập VM trước khi bấm
> record. Không chạy `Create` trên laptop vật lý; chỉ chạy trong VM có snapshot.

---

## 0. Chuẩn bị trước khi quay (làm 1 lần)

- [ ] VM `NT230-D12-WinLab` đang ở snapshot `clean-baseline`, đã poweroff.
- [ ] Copy repo vào VM, ví dụ `C:\NT230\D12-WMI-Persistence-Detection`.
- [ ] Trong VM đã cài PowerShell 5.1 và Guest Additions 7.0.26.
- [ ] Đã test trước toàn bộ lệnh dưới đây **không quay**.
- [ ] Xóa marker cũ và object sót:
  ```powershell
  Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
  .\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Remove
  ```
- [ ] Kiểm tra không còn object:
  ```powershell
  Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
    Where-Object Name -like 'NT230_D12_*'
  ```
- [ ] Đặt font PowerShell 20-22, cửa sổ 1280x800, tắt thông báo Windows.
- [ ] Chuẩn bị sẵn 2 cửa sổ: VM PowerShell (trái) và WSL/terminal host (phải).
- [ ] Đặt tên file: `D12-PoC-V1-demo.mp4`.

### Checklist an toàn

- [ ] Chỉ quay trong VM; không quay host vật lý.
- [ ] Không dùng `-Force` trên máy thật.
- [ ] Sau khi quay: `-Action Remove`, kiểm tra rỗng, restore snapshot
      `clean-baseline`, poweroff.
- [ ] Không để lộ password, hostname cá nhân, email, token.

---

## 1. Bố cục hình

```text
+---------------------------------------------------------------+
|  VM Windows 10 - PowerShell elevated (trái, 70% màn hình)      |
|                                                               |
|  C:\NT230\D12-WMI-Persistence-Detection>                      |
|  .\poc\Invoke-WmiSubscription.ps1 ...                          |
|                                                               |
+-----------------------------------+---------------------------+
|  WSL/terminal host (phải, 30%)    |  Slide/overlay nhỏ        |
|  python3 -m detector.cli ...      |  "T1546.003 - WMI"        |
+-----------------------------------+---------------------------+
```

- Góc dưới trái: overlay nhỏ ghi **V1 - Timer + CommandLineEventConsumer**.
- Khi chạy lệnh dài, zoom nhẹ vào vùng command line.
- Chuyển cảnh bằng cut, không dùng hiệu ứng phức tạp.

---

## 2. Kịch bản từng cảnh

| Thời gian | Cảnh | Hình ảnh | Lời thoại chính |
|---:|---|---|---|
| 0:00-0:20 | Mở đầu | Slide tiêu đề | Giới thiệu D12, T1546.003, mục tiêu clip |
| 0:20-0:50 | Cơ chế | Slide 3 object hoặc `docs/02` | Filter -> binding -> consumer; vì sao persistent |
| 0:50-1:20 | VM guard | VM PowerShell | Đây là VirtualBox; guard từ chối host vật lý |
| 1:20-2:10 | Dry-run | PowerShell | Chạy `-DryRun`: không tạo object, chỉ in config |
| 2:10-3:30 | Create thật | PowerShell | Tạo V1 `-Keep`; marker xuất hiện sau ~20s |
| 3:30-4:20 | Object + 5861 | PowerShell | 3 object; 5861 ghi nhận; giải thích từng object |
| 4:20-5:00 | Cleanup | PowerShell | `-Action Remove`; kiểm tra rỗng |
| 5:00-5:50 | Reboot evidence | File/JSON | Object sống qua reboot, marker tạo lại |
| 5:50-6:40 | Detector | Host terminal | Quét evidence thật, `MALICIOUS 60/100` |
| 6:40-7:10 | Kết | Slide/VM | Rollback snapshot; rubric A; không chạy host |

### Cảnh 0 - Mở đầu (0:00-0:20)

**Hình:** slide tiêu đề:

```text
D12 - WMI Event Subscription Persistence
T1546.003 - PoC + Detector
```

**Lời thoại:**

> "Đây là demo PoC T1546.003: tạo permanent WMI event subscription trong một
> VM Windows 10 có snapshot. Mục tiêu chỉ là ghi marker text, không có payload
> thật, không network, không credential."

### Cảnh 1 - Cơ chế (0:20-0:50)

**Hình:** slide hoặc mở [`docs/02-mechanism.md`](02-mechanism.md) mục 2.

**Lời thoại:**

> "Một subscription gồm ba object: `__EventFilter` quyết định khi nào chạy,
> `__EventConsumer` quyết định chạy gì, và `__FilterToConsumerBinding` nối hai
> object. Sau khi tạo, WMI service giữ chúng trong repository, nên process của
> attacker không cần còn sống."

### Cảnh 2 - Kiểm tra VM guard (0:50-1:20)

**Thao tác:**

```powershell
cd C:\NT230\D12-WMI-Persistence-Detection
Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model
```

**Kỳ vọng:** `innotek GmbH` / `VirtualBox`.

**Lời thoại:**

> "Script có VM guard: nếu không phát hiện hypervisor, nó từ chối tạo object.
> Đây là lớp bảo vệ để không bao giờ chạy PoC trên laptop vật lý."

### Cảnh 3 - Dry-run (1:20-2:10)

**Thao tác:**

```powershell
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -DryRun `
  -EvidencePath .\reports\poc-dryrun\demo-v1.json
```

Sau đó mở file:

```powershell
Get-Content .\reports\poc-dryrun\demo-v1.json |
  Select-String 'dry_run|created|ConsumerClass|EventNamespace'
```

**Kỳ vọng:**

- `"dry_run": true`
- `"created": []`
- `ConsumerClass: CommandLineEventConsumer`
- `EventNamespace: root\default`

**Lời thoại:**

> "Trước khi tạo thật, mình chạy dry-run. Script chỉ in cấu hình, không gọi
> `Set-WmiInstance`. `created` rỗng chứng minh chưa có object nào được tạo.
> Đây cũng là cách kiểm tra variant trước khi chạy trong VM."

### Cảnh 4 - Tạo subscription thật (2:10-3:30)

**Thao tác:**

```powershell
Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -WaitForMarker -Keep `
  -EvidencePath .\reports\poc-v1-demo.json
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

> "Mình dùng `-Keep` để giữ object lại quan sát. Timer 15 giây, consumer là
> `CommandLineEventConsumer`, chạy `cmd.exe /c echo` ghi marker. Marker xuất
> hiện sau khoảng 20 giây. Đây là hành vi persistence thật, nhưng payload chỉ
> là text."

**Nếu marker chưa thấy:** tăng `-TimeoutSeconds 120`; kiểm tra
`EventNamespace = root\default`; không cắt cảnh, giải thích đang chờ timer.

### Cảnh 5 - Kiểm tra object và 5861 (3:30-4:20)

**Thao tác:**

```powershell
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Status
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Where-Object Name -like 'NT230_D12_*' |
  Format-List Name, Query, EventNamespace
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
  Where-Object { "$($_.Filter)" -like '*NT230_D12_*' } |
  Format-List Filter, Consumer
```

**Kỳ vọng:** 1 filter, 1 consumer, 1 binding.

**Lời thoại:**

> "Đây là đúng ba object của một permanent subscription. Filter nằm trong
> `root\subscription`, nhưng `EventNamespace` là `root\default` vì
> `__TimerEvent` được phục vụ từ đó. Đây là lỗi cấu hình đầu tiên mình gặp
> trong lab và đã sửa."

Nếu muốn chiếu 5861:

```powershell
Get-WinEvent -LogName Microsoft-Windows-WMI-Activity/Operational -MaxEvents 100 |
  Where-Object Id -eq 5861 |
  Select-Object -First 1 TimeCreated, Message |
  Format-List
```

**Lời thoại thêm:**

> "Event 5861 chứa nguyên definition của filter và consumer. Detector có thể
> dựng lại subscription từ log này ngay cả khi không query được repository."

### Cảnh 6 - Cleanup (4:20-5:00)

**Thao tác:**

```powershell
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Remove
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Where-Object Name -like 'NT230_D12_*'
```

**Kỳ vọng:** `removed=4`; lệnh kiểm tra không trả về gì.

**Lời thoại:**

> "Cleanup xóa cả filter, consumer, binding và timer. Đây là bằng chứng
> auto-cleanup hoạt động, không để lại persistence sau demo."

### Cảnh 7 - Bằng chứng reboot (5:00-5:50)

**Hình:** mở file trên host hoặc VM:

```text
reports/vm-live/reboot/summary.json
reports/vm-live/reboot/marker-after-reboot.txt
```

**Lời thoại:**

> "Đây là lần chạy reboot đã thực hiện trước đó. V1 được tạo với `-Keep`, marker
> bị xóa trước khi reboot. Sau khi VM boot lại, repository vẫn còn 1 filter,
> 1 consumer, 1 binding; timer tạo lại marker lúc 14:12:15Z, sau boot
> 14:11:14Z. Cleanup xóa 4 object và snapshot được restore."

**Nếu quay live:** dùng harness
[`scripts/vm/Reboot-Persistence-Test.ps1`](../scripts/vm/Reboot-Persistence-Test.ps1),
nhưng clip sẽ dài hơn 60-90 giây; nên dùng evidence có sẵn và nói rõ.

### Cảnh 8 - Detector trên dữ liệu thật (5:50-6:40)

**Hình:** terminal WSL/host.

**Thao tác:**

```bash
cd /mnt/d/D12-WMI-Persistence-Detection
python3 -m detector.cli scan --scenario reports/vm-live/reboot
```

**Kỳ vọng:**

```text
verdict  : MALICIOUS   score=60/100
+25 R01 ...
+15 R04 ...
+10 R05 ...
+10 R09 ...
```

**Lời thoại:**

> "Detector chấm dữ liệu thật là `MALICIOUS 60/100`: R01 consumer class,
> R04 command interpreter, R05 user-writable path, R09 non-SYSTEM creator.
> Điểm 60 thay vì 70 vì event 5861 thật ghi user SYSTEM, nên R13 không kích
> hoạt. Đây là khác biệt telemetry thật, không phải lỗi detector."

### Cảnh 9 - Kết và rollback (6:40-7:10)

**Hình:** VM desktop hoặc slide tổng kết.

**Lời thoại:**

> "Clip này chứng minh PoC chạy thật trong VM, tạo đúng ba object, marker xuất
> hiện, cleanup sạch, và có bằng chứng persistence qua reboot. Toàn bộ chạy
> trong VM có snapshot; laptop vật lý không bao giờ tạo object."

**Thao tác sau khi ngừng quay:**

```bash
VBoxManage snapshot "NT230-D12-WinLab" restore clean-baseline
VBoxManage discardstate "NT230-D12-WinLab"
```

---

## 3. Lệnh copy nhanh (dán vào PowerShell)

```powershell
cd C:\NT230\D12-WMI-Persistence-Detection
Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model

.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -DryRun `
  -EvidencePath .\reports\poc-dryrun\demo-v1.json
Get-Content .\reports\poc-dryrun\demo-v1.json |
  Select-String 'dry_run|created|ConsumerClass|EventNamespace'

Remove-Item C:\Users\Public\nt230_d12_marker.txt -ErrorAction SilentlyContinue
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -WaitForMarker -Keep `
  -EvidencePath .\reports\poc-v1-demo.json
Get-Content C:\Users\Public\nt230_d12_marker.txt
.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Status

.\poc\Invoke-WmiSubscription.ps1 -Variant V1 -Action Remove
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
  Where-Object Name -like 'NT230_D12_*'
```

---

## 4. Phương án dự phòng

| Sự cố | Xử lý khi đang quay |
|---|---|
| Marker chưa xuất hiện | Nói "timer chưa tới", tăng `-TimeoutSeconds`, chờ; không cắt cảnh |
| `Access denied` | Kiểm tra PowerShell đã elevated; dừng, mở lại elevated, quay lại cảnh |
| VM guard từ chối | Đang ở host vật lý — **dừng**, chuyển vào VM |
| Không có 5861 | Giải thích log có thể bị tắt; dùng repository mode; không fake |
| Detector không có trong VM | Chuyển sang host WSL, quét `reports/vm-live/reboot` |
| Quên cleanup | Dừng quay, chạy `-Action Remove`, kiểm tra rỗng, quay lại cảnh cleanup |

---

## 5. Sau khi quay

- [ ] Chạy `-Action Remove`; kiểm tra không còn `NT230_D12_*`.
- [ ] Restore snapshot `clean-baseline`; `discardstate`; poweroff.
- [ ] Kiểm tra clip không lộ password/hostname cá nhân.
- [ ] Lưu file: `D12-PoC-V1-demo.mp4`.
- [ ] Ghi chú clip đã dùng evidence reboot có sẵn hay quay live.

---

## 6. Lời thoại liền mạch (nếu muốn đọc liền)

> "Đây là demo PoC T1546.003 trong VM Windows 10 có snapshot. Một permanent
> WMI subscription gồm filter, consumer và binding. Mình kiểm tra guard trước:
> đây là VirtualBox, nên script cho phép chạy. Mình chạy dry-run trước để chứng
> minh không tạo object — `created` rỗng. Sau đó chạy V1 với `-Keep`: timer 15
> giây, consumer CommandLine ghi marker text. Marker xuất hiện sau khoảng 20
> giây. Kiểm tra repository thấy đúng 1 filter, 1 consumer, 1 binding; event
> 5861 chứa definition. Cleanup xóa 4 object và kiểm tra rỗng. Bằng chứng reboot
> cho thấy object sống qua reboot và marker được tạo lại. Detector chấm dữ liệu
> thật là MALICIOUS 60/100. Cuối cùng mình restore snapshot để trả VM về trạng
> thái sạch."
