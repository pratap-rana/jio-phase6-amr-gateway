# Codec & Transcoding Final Validation (`CODEC_FINAL_VALIDATION.md`)

**Test Binary:** `artifacts/linux-amd64/bin/test_codecs` (`tests/test_codecs.c`)  
**Linked Libraries:** Built from `sources/opencore-amr` (`libopencore-amrnb.a`, `libopencore-amrwb.a`) + `libvo-amrwbenc` (`0.1.3-2`), plus PJMEDIA `opencore_amr.c` (`octet_align=PJ_TRUE`, `AMR-NB 12200 bps`, `vad=0`, `mode-set`).

---

## Automated Codec & Transcoding Results (50 × 20 ms Frames = 1.0 s Synthetic 1 kHz Sine)

| Test Case | Status | Measured Output / Correlation | Latency |
|---|---|---|---|
| **AMR-NB Encode/Decode (`MR122`)** | **PASS** | `1600` bytes / 50 frames (`32` B/frame), `xcorr = 0.9942` | `86.7 us/frame` |
| **AMR-WB Encode/Decode (`Mode 8`)** | **PASS** | `3050` bytes / 50 frames (`61` B/frame), `xcorr = 0.9958` | `235.1 us/frame` |
| **PCMU (`G.711u`) Encode/Decode** | **PASS** | `xcorr = 1.0000` | `< 5 us/frame` |
| **PCMA (`G.711a`) Encode/Decode** | **PASS** | `xcorr = 1.0000` | `< 5 us/frame` |
| **AMR-NB ↔ PCMU Transcode** | **PASS** | `xcorr = 0.9765` | Sub-millisecond |
| **AMR-NB ↔ PCMA Transcode** | **PASS** | `xcorr = 0.9767` | Sub-millisecond |
| **AMR-WB (16 kHz) ↔ PCMU (8 kHz) Transcode** | **PASS** | `xcorr = 0.9720` | Sub-millisecond |
| **AMR-WB (16 kHz) ↔ PCMA (8 kHz) Transcode** | **PASS** | `xcorr = 0.9705` | Sub-millisecond |

- **Summary:** `CODEC_SUITE_SUMMARY: ALL_PASS (failures=0)`
- **B2BUA Frame Aggregation:** `src/jio_phase6_b2bua.c` (`set_codecs`) sets `frm_per_pkt = 20 / param.info.frm_ptime` (`2` frames/20 ms for G.711, `1` frame/20 ms for AMR) with `vad = 0`, `cng = 0`, `plc = 1`.
