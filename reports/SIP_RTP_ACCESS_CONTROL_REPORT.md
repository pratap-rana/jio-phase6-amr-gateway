# SIP & RTP Access Control Report (Phase 8.1)

**Sources Created/Hardened:** `src/jio_phase6_b2bua.c`, `deploy/nftables.conf`

---

## 1. Network Binding & ACL Hardening (`src/jio_phase6_b2bua.c`)
- **Removed Unrestricted `0.0.0.0` Default:** Added `BIND_IP` (defaults to `127.0.0.1` for safe local-only default; set to Pi's static LAN IP `192.168.31.x` in production).
  - Applied `bound_addr` and `public_addr` to `udp_cfg`, `tls_cfg`, `loc_cfg.rtp_cfg`, and `up_cfg.rtp_cfg` (`RTP_PORT=4000`, `port_range=50` → `4000–4050`).
- **Source IP ACL (`LOCAL_ALLOW_IP`):** `is_allowed_local_src()` checks `rdata->pkt_info.src_name` in both `on_rx_request_local()` and `on_incoming_call()`, returning `403 Forbidden` to any unauthorized peer.
- **Local SIP Digest Authentication (`verify_local_digest()`):**
  - Challenges `REGISTER` and `INVITE` on the local UDP leg with `401 Unauthorized` (`WWW-Authenticate: Digest realm="jio-b2bua.local", nonce="...", qop="auth", algorithm=MD5`).
  - Verifies MD5 `HA1`/`HA2`/`response` using `pj_md5_*` before accepting registration or placing upstream calls.
- **`nftables` Ruleset (`deploy/nftables.conf`):**
  - Default `drop` input policy; permits UDP `5061` only from `192.168.31.77` and UDP `4000–4050` only from `{ 192.168.31.77, 192.168.31.1 }` on `eth0`. Zero WAN exposure.

## 2. Verification
- **`unauthorized_ip_rejected` (AMD64 & ARM64):** **PASS** (`403 Forbidden` returned when `LOCAL_ALLOW_IP=192.0.2.99`).
- **`invalid_local_digest_rejected` (AMD64 & ARM64):** **PASS** (`401 Unauthorized` returned on wrong password).
- **`nftables` Enforcement on Physical Pi:** **NOT TESTED** (no physical Pi deployment in this phase).
