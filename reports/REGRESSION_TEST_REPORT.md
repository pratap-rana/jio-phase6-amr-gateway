# Regression Test Report (Phase 8.1 — Hardened AMD64 & ARM64)

**Suites Executed:** `artifacts/linux-amd64/bin/test_codecs` + `tests/test_sip_mock.py` (inside `--network none` Docker containers)

---

## 1. SIP, Security, RTP & DTMF Regression Matrix

| Test Case | AMD64 | ARM64 (`qemu-aarch64-static`) | Evidence |
|---|---|---|---|
| **Upstream `REGISTER` + IMS Headers** | **PASS** | **PASS** | `+sip.instance`, `reg-id=1`, `User-Agent: JUICEJFV-1.3.32`. |
| **Upstream Digest `401` → `200 OK`** | **PASS** | **PASS** | Synthetic secret loaded from `SIP_PASSWORD_FILE`. |
| **Yealink Local Digest `REGISTER`** | **PASS** | **PASS** | `401` challenge → valid MD5 Digest → `200 OK`. |
| **Invalid Local Digest Rejection** | **PASS** | **PASS** | Wrong password rejected with `401 Unauthorized`. |
| **Unauthorized IP Rejection (`LOCAL_ALLOW_IP`)** | **PASS** | **PASS** | Non-matching source IP rejected with `403 Forbidden`. |
| **Outbound `INVITE` / `ACK` / `BYE`** | **PASS** | **PASS** | Authenticated local `INVITE` → `+919876543210` → `200`/`ACK`/`BYE`. |
| **AMR-NB / WB SDP Negotiation** | **PASS** | **PASS** | `AMR/8000` (`octet-align=1;mode-set=0..7`) ↔ `PCMU/8000` + `telephone-event/8000`. |
| **Bidirectional RTP** | **PASS** | **PASS** | Both: `yealink_rtp_rx = 100`, `jio_rtp_rx = 114`. |
| **RFC 4733 / 2833 DTMF Relay** | **PASS** | **PASS** | Both: `jio_dtmf_rx = 12`. |
| **TLS Verification (`TLS_VERIFY=1`)** | **PASS** | **PASS** | Rejects untrusted self-signed cert. |
| **Credential Leakage Check** | **PASS** | **PASS** | Zero leaks in `/proc/<pid>/cmdline`, `environ`, and logs. |
| **Codec Suite (8/8 checks)** | **PASS** | **NOT TESTED** *(static `test_codecs` built for AMD64)* | `AMR-NB`, `AMR-WB`, `PCMU`, `PCMA`, and 4 transcoding pairs (`xcorr >= 0.9705`). |

## 2. Resource Usage
- **AMD64:** `9,832 KB` RSS, `0.06 s` CPU.
- **ARM64 (QEMU):** `34,812 KB` RSS, `0.70 s` CPU.
