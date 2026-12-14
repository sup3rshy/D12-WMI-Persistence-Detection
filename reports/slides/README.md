# Slide: PoC + Detector core engine

Bộ slide section 15 trang, thiết kế theo style của deck D12 hiện có: nền tối,
accent cam/cyan, kicker + title + card.

## File

- `D12-PoC-Detector-Core-Engine.pptx` - bản editable (python-pptx).
- `D12-PoC-Detector-Core-Engine.pdf` - bản export để trình chiếu.

## Nội dung

| Trang | Nội dung |
|---:|---|
| 1 | Title + agenda |
| 2 | Section 01 - PoC |
| 3 | Ba object: filter / binding / consumer |
| 4 | 5 biến thể V1-V5 |
| 5 | Luồng V1: timer 15s, marker ~23s |
| 6 | Bằng chứng + reboot |
| 7 | An toàn: guard, prefix, cleanup, rollback |
| 8 | Section 02 - Detector core engine |
| 9 | Pipeline parser → rules → scoring → output |
| 10 | 6 lớp tín hiệu |
| 11 | 14 rule |
| 12 | Scoring + allow-list + critical override |
| 13 | Trace B6 / M8 / M21 |
| 14 | Metrics + validation (40 scenario) |
| 15 | CLI + reproducibility + kết luận |

## Tái sinh

```bash
python3 scripts/make_poc_detector_slides.py
```

Sau đó export PDF bằng Office tool nếu cần. Số liệu lấy từ trạng thái repo
2026-12-14: 40 scenario, strict P=1.000 R=0.958 F1=0.979, triage 1.000,
56 test, 82 checksum.
