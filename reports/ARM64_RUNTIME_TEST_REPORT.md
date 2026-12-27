# ARM64 Runtime Test Report (Phase 7)

**Binary Tested:** `artifacts/linux-arm64/bin/jio_phase6_b2bua` (`ELF 64-bit LSB pie executable, ARM aarch64`)  
**ARM64 Runtime Method:**
- (a) `docker run --privileged --platform linux/arm64` initially failed with `exec /usr/bin/uname: exec format error`.
- (b) Installed `qemu-user-static` + `qemu-user-binfmt` on the WSL2 Debian host, then executed inside an isolated `--platform linux/arm64 --network none` `arm64v8/debian:bookworm-slim` container (`uname -m` = `aarch64`).

---

## Mock Suite Results: ARM64 vs AMD64 Comparison (`tests/test_sip_mock.py`)

| Check | ARM64 (`aarch64`) | AMD64 (`x86_64`) | Evidence |
|---|---|---|---|
| **Upstream TLS `REGISTER` + IMS Headers** | **PASS** | **PASS** | `User-Agent: JUICEJFV-1.3.32`, `+sip.instance`, `reg-id=1`. |
| **Digest Auth `401` → `200 OK`** | **PASS** | **PASS** | Valid MD5 `Authorization` response verified by mock Jio IMS. |
| **Yealink Local `REGISTER`** | **PASS** | **PASS** | Mock Yealink (`127.0.0.1:15070`) registered on `:15061` UDP (`200 OK`). |
| **`INVITE` / `180` / `200` / `ACK` / `BYE`** | **PASS** | **PASS** | `9876543210` normalized to `+919876543210`; clean `BYE` teardown. |
| **AMR-NB / WB SDP Negotiation** | **PASS** | **PASS** | Upstream `AMR/8000` (`octet-align=1;mode-set=0..7`) ↔ Local `PCMU/8000` + `telephone-event/8000`. |
| **Bidirectional RTP** | **PASS** | **PASS** | Both architectures: `yealink_rtp_rx = 100`, `jio_rtp_rx = 114`. |
| **RFC 4733 / 2833 DTMF Relay** | **PASS** | **PASS** | Both architectures: `jio_dtmf_rx = 12` (`on_dtmf_digit` callback). |
| **`TLS_VERIFY=1` Untrusted Cert Rejection** | **PASS** | **PASS** | Rejects untrusted self-signed mock cert when `TLS_VERIFY=1`. |
| **Live Jio IMS / Live Yealink / Live Calls** | **NOT TESTED** | **NOT TESTED** | Protected by Phase 7 safety rules. |
