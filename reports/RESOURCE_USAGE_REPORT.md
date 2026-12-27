# Resource Usage Report (ARM64 vs AMD64 Mock Call)

**Workload:** Upstream TLS `REGISTER` + `401` Digest + Yealink UDP `REGISTER` + `INVITE`/`200`/`ACK` + bidirectional AMR ↔ PCMU RTP (`100`/`114` packets) + RFC 2833 DTMF (`12` packets) + `BYE`.

| Metric | AMD64 Native (`linux-amd64`) | ARM64 QEMU Emulated (`linux-arm64`) | Notes |
|---|---|---|---|
| **Peak Observed RSS (`VmRSS`)** | `9,972 KB` (~`9.7 MB`) | `34,780 KB` (~`34.0 MB`) | ARM64 figure includes `qemu-aarch64-static` user-mode JIT overhead; native Raspberry Pi 4/5 RSS is expected to match ~`10 MB`. |
| **CPU Time (`utime + stime`)** | `0.06 s` | `0.77 s` | ARM64 figure includes QEMU binary translation; native ARM64 CPU load for 1–2 concurrent calls is minimal (< 5% of 1 core). |
| **RTP Forwarding** | `100` YL RX / `114` Jio RX | `100` YL RX / `114` Jio RX | Identical packet counts on both architectures. |

- **Status:** **PASS**
