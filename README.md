# Jio IMS B2BUA Gateway (`jio-phase6-amr-gateway`)

Standalone PJSIP-based SIP/RTP Back-to-Back User Agent (B2BUA) that bridges a local LAN IP phone (e.g. Yealink T31P) to Jio Fiber / AirFiber IMS (`5068/TLS`) with bidirectional audio transcoding (`AMR-WB` / `AMR-NB` <-> `PCMU` / `PCMA` / `G.722`).

## Key Features
- **Static OpenWrt ARM64 (`aarch64-linux-musl`) binary** — runs directly on routers like Xiaomi AX6000 without needing a PC.
- **Bidirectional Transcoding:** `AMR-WB` / `AMR-NB` (octet-align=1, VAD=0, PLC=1) <-> `PCMU` / `PCMA` / `G.722`.
- **Hardened Security:**
  - Strict TLS CA verification (`TLS_VERIFY=1`, `TLS_CA_FILE`).
  - Fail-closed local SIP Digest authentication (`LOCAL_AUTH_USER`, `LOCAL_AUTH_PASS_FILE`) with memory wiping.
  - Optional IP allowlist (`LOCAL_ALLOW_IP`) and `nftables` rules (`deploy/nftables.conf`).
- **Caller ID & Multi-subnet Support:** Rewrites `From` / `P-Asserted-Identity` / `Remote-Party-ID` on inbound calls and rewrites `Contact` / SDP `c=` IP for local LAN clients.

## Directory Layout
- `src/jio_phase6_b2bua.c` — Main B2BUA implementation.
- `scripts/` — Cross-compile build scripts (`build_openwrt_musl_tls_ca.sh`, `fast_rebuild_openwrt_musl.sh`) and offline security/regression test suites.
- `deploy/nftables.conf` — Example firewall rules for SIP/RTP access control.
- `tests/` — Offline codec and mock SIP/TLS test harnesses.
- `reports/` — Build, codec, security, and regression reports.

## Building for OpenWrt ARM64 (`musl`)
```sh
docker build -f Dockerfile.alpine-arm64-musl -t jio-alpine-arm64-musl:latest .
docker run --rm --platform linux/arm64 -v "$PWD:/work" jio-alpine-arm64-musl:latest sh /work/scripts/build_openwrt_musl_tls_ca.sh
```
For incremental rebuilds of `src/jio_phase6_b2bua.c` after the static libraries are cached in `artifacts/openwrt-arm64-musl/`:
```sh
docker run --rm --platform linux/arm64 -v "$PWD:/work" jio-alpine-arm64-musl:latest sh /work/scripts/fast_rebuild_openwrt_musl.sh
```
