# Phase 8 Deployment Design (ARM64 Standalone Gateway)

**Target Hardware:** Raspberry Pi 4 / 5 (or ARM64 Linux SBC) on wired Ethernet (`eth0`), static DHCP lease `192.168.31.x` on Jio Router (`192.168.31.1`).

---

## 1. Runtime Architecture
```text
Jio Router (192.168.31.1:5068, TLS, AMR-NB/WB)
        ↕
[ARM64 Appliance: systemd + unshare --uts + jio_phase6_b2bua]
  - Upstream leg: TLS (:5068), +sip.instance, reg-id=1
  - Media bridge: OpenCORE AMR-NB/WB <-> G.711 PCMU/PCMA (20ms, VAD=0, PLC=1)
  - Local leg: UDP (:5061) + RFC 2833 DTMF (firewalled to 192.168.31.77 only)
        ↕
Yealink SIP-T31P (192.168.31.77:5060, UDP, PCMU)
```

---

## 2. Startup & Watchdog Wrapper Design
- **Startup (`register_phase6.sh` via `systemd`):**
  - Uses `unshare --uts` + `hostname "$DEVICE_HOST"` (from `jiofiber-bridge/scripts/register.sh`) so `pj_gethostname()` matches the whitelisted device without altering the Pi's OS hostname.
  - Fetches current rotating `userpwd` non-interactively via `jfc_configure.py` (once the Pi's `DEVICE_HOST` is whitelisted with explicit user approval) and passes it to `jio_phase6_b2bua` (requiring a small update in `jio_phase6_b2bua.c` to accept/scrub credential input cleanly).
- **Watchdog (`healthcheck.sh` + `systemd` timer every 2 min):**
  - Checks `ss -tnH state established` for `${ROUTER_IP}:5068`.
  - If the TLS socket drops, runs `systemctl restart jiofiber-phase6` so `register_phase6.sh` re-fetches `userpwd` and re-registers.
- **Supervision, Crash Recovery & Log Rotation:**
  - `systemd` unit: `After=network-online.target`, `Restart=always`, `RestartSec=20` (prevents `:8443`/`:5068` hammering), `StartLimitIntervalSec=300`, `StartLimitBurst=5`.
  - `journald` cap (`/etc/systemd/journald.conf.d/jio.conf`): `SystemMaxUse=50M`, `MaxRetentionSec=7day` (protects Raspberry Pi SD card from wear), paired with `LOG_LEVEL=3`.
- **Host Firewall (`ufw` / `nftables`):**
  - Default deny incoming; allow SSH (`22/tcp`) from LAN admin only, UDP `5061` from `192.168.31.77`, and UDP `4000:4050` (RTP) from `192.168.31.77` and `192.168.31.1`.
