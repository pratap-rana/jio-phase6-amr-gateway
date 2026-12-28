# Jio IMS B2BUA Gateway for OpenWrt (`jio-phase6-amr-gateway`)

Standalone PJSIP-based SIP/RTP Back-to-Back User Agent (B2BUA) that runs **directly on an OpenWrt ARM64 router** (no Docker, no Asterisk, and no PC required at runtime). It bridges a LAN IP phone (e.g. Yealink T31P) to Jio Fiber / AirFiber IMS (`5068/TLS`) with bidirectional audio transcoding (`AMR-WB` / `AMR-NB` <-> `PCMU` / `PCMA` / `G.722`).

## Architecture (Standalone OpenWrt)
```text
[Yealink IP Phone] <-- SIP/UDP (:15061) + RTP (:4000+) --> [OpenWrt Router: jio_phase6_b2bua] <-- SIP/TLS (:5068) + RTP --> [Jio ONT / IMS]
```

- **Zero runtime dependencies:** Compiled as a single static `aarch64-linux-musl` binary (`/usr/bin/jio_phase6_b2bua`, ~6.1 MB stripped).
- **No Docker / PC needed:** Runs natively under OpenWrt `procd` (`openwrt/init.d/jio-b2bua`) with optional router status LED monitoring (`openwrt/jio-led-monitor.sh`: Green = standby, Blinking Blue = active call, Red = down).
- **Bidirectional Transcoding:** `AMR-WB` / `AMR-NB` (octet-align=1, VAD=0, PLC=1, 80 ms initial jitter buffer) <-> `PCMU` / `PCMA` / `G.722`.
- **Hardened Security:**
  - Strict TLS CA verification (`TLS_VERIFY=1`, `TLS_CA_FILE`).
  - Fail-closed local SIP Digest authentication (`LOCAL_AUTH_USER`, `LOCAL_AUTH_PASS_FILE`) with memory wiping.
  - Optional IP allowlist (`LOCAL_ALLOW_IP`) and `nftables` rules (`deploy/nftables.conf`).
- **Caller ID & LAN Support:** Rewrites `From` / `P-Asserted-Identity` / `Remote-Party-ID` on inbound calls and rewrites `Contact` / SDP `c=` IP for local LAN clients.

## OpenWrt Router Installation
1. Copy the compiled static binary to `/usr/bin/jio_phase6_b2bua` (`chmod +x`).
2. Copy `openwrt/init.d/jio-b2bua` and `openwrt/init.d/jio-led-monitor` to `/etc/init.d/` (`chmod +x`) and `openwrt/jio-led-monitor.sh` to `/usr/bin/` (`chmod +x`).
3. Create `/etc/jio-voice/jio-b2bua.conf` from `openwrt/jio-b2bua.conf.example`, place your secret files (`chmod 600`) and Jio `5068` CA certificate (`/etc/jio-voice/jio_5068_ca.pem`).
4. Enable and start the OpenWrt services:
   ```sh
   /etc/init.d/jio-b2bua enable && /etc/init.d/jio-b2bua start
   /etc/init.d/jio-led-monitor enable && /etc/init.d/jio-led-monitor start
   ```
5. Point your IP phone (e.g., Yealink T31P) to `<OPENWRT_LAN_IP>:15061` (UDP) using `LOCAL_AUTH_USER` and the local secret.

## Directory Layout
- `src/jio_phase6_b2bua.c` — Main B2BUA C source.
- `openwrt/` — OpenWrt `procd` init scripts, LED monitor, and example config (no Docker).
- `scripts/` — Cross-compile scripts (`build_openwrt_musl_tls_ca.sh`, `fast_rebuild_openwrt_musl.sh`) and offline security/regression tests.
- `deploy/nftables.conf` — Example OpenWrt firewall rules for SIP/RTP access control.
- `tests/` — Offline codec and mock SIP/TLS test harnesses.
- `reports/` — Build, codec, security, and regression reports.

## Cross-Compiling the OpenWrt Binary (Build Machine Only)
If you modify `src/jio_phase6_b2bua.c`, you can cross-compile a fresh static `aarch64-linux-musl` binary on any build machine (using `musl` gcc or the Alpine ARM64 build environment):
```sh
sh scripts/build_openwrt_musl_tls_ca.sh
# Or for fast incremental rebuilds once static libs are cached:
sh scripts/fast_rebuild_openwrt_musl.sh
```
## Contributors

Thanks to everyone who contributed to this project!

- **[Pratap Rana](https://github.com/pratap-rana)** — Project Creator & Maintainer
  - Jio IMS SIP integration
  - AMR-NB / AMR-WB gateway development
  - OpenWrt router deployment
  - IP Phone integration and testing (Yealink SIP-T31P)
  - SIP call testing and troubleshooting

Contributions, bug reports, and suggestions are welcome!
