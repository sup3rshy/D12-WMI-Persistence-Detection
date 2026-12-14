# Slide D12 - WMI Persistence Detection

Bộ slide hoàn chỉnh 21 trang, thiết kế theo style D12: nền tối, accent cam/cyan,
kicker + title + card, không dùng ảnh nền phụ thuộc mạng.

## File chính

- `slide-WMI-Event-Subscription-la-gi.pptx` / `.pdf` / `.png` - slide lẻ thay thế đúng slide "WMI Event Subscription là gì?" bị lỗi trong deck gốc (trang 10).

- `D12-WMI-Persistence-Full.pptx` - bản editable (python-pptx), 21 slide.
- `D12-WMI-Persistence-Full.pdf` - bản export để trình chiếu.

## Nội dung

| Trang | Nội dung |
|---:|---|
| 1 | Title + agenda |
| 2 | Vì sao kẻ tấn công chọn WMI? |
| 3 | WMI trong chuỗi tấn công |
| 4 | Kiến trúc WBEM + CIM |
| 5 | Ba object của subscription + trigger types |
| 6 | Vòng đời: xâm nhập → thiết lập → reboot |
| 7 | PoC: 5 biến thể V1-V5 |
| 8 | V1 flow: timer 15s, marker ~23s |
| 9 | Bằng chứng + reboot |
| 10 | An toàn: guard, cleanup, rollback |
| 11 | Detector pipeline |
| 12 | 6 lớp tín hiệu |
| 13 | 14 rule |
| 14 | Scoring + allow-list + critical override |
| 15 | Trace B6 / M8 / M21 |
| 16 | Dataset 40 scenario, 3 nguồn |
| 17 | Metrics + validation |
| 18 | Giới hạn |
| 19 | Rubric A/B/C/D + tái lập |
| 20 | Demo video (khung chèn video) |
| 21 | Takeaways / cảm ơn |

## Tái sinh

```bash
python3 scripts/make_full_slides.py
```

Sau đó export PDF bằng Office tool nếu cần. Số liệu lấy từ repo ngày
2026-12-14: 40 scenario, strict R=0.958, triage R=1.000, 56 test, 82 checksum.

## Bản section cũ

`D12-PoC-Detector-Core-Engine.pptx` / `.pdf` vẫn được giữ như bản rút gọn
15 slide cho phần PoC + detector, nếu cần chèn riêng.
