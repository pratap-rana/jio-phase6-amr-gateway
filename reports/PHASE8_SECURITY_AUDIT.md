# Phase 8 Security Audit (`jio_phase6_b2bua` Deployment Design)

**Scope:** Read-only security audit of `src/jio_phase6_b2bua.c`, `sources/jiofiber-bridge/scripts/register.sh`, `healthcheck.sh`, and `systemd/jiofiber-bridge.service`. No live credentials were accessed or modified.

---

## 1. Security Controls Assessment

| Control | Status | Findings & Required Hardening |
|---|---|---|
| **Credential Storage & Passing** | **FAIL (Needs Hardening)** | `jio_phase6_b2bua.c` reads `SIP_PASSWORD` via `getenv()` (exposed in `/proc/<pid>/environ` to same UID/root), whereas `register.sh` passes `$PW` via `argv[2]` (`jio_b2bua.c` scrubs `argv[2]`). **Fix before live deploy:** pass credentials via `memfd`/pipe or scrub `SIP_PASSWORD` from `environ` after `pjsua_acc_add()`, and store `.env` as `0600 root:root` (or dedicated service user). |
| **Rotating Password Refresh (`register.sh` + `jfc_configure.py`)** | **NOT TESTED** | `register.sh` runs `jfc_configure.py -l 5` inside `unshare --uts` and captures `userpwd` in `$PW`. Note: `jfc_configure.py` is **not** bundled in `jiofiber-bridge` and must be sourced/verified separately; never enable `set -x` in `register.sh` or log `$PW`. |
| **TLS Certificate Verification (`:5068`)** | **PASS (Verified in Mock)** | `TLS_VERIFY=1` rejects untrusted certs (`tls_verify_rejects_untrusted: PASS`). For Jio's self-signed `CN=jiofiber.local.html` cert (no SAN), either import the router X.509 cert into the Pi trust store (and verify CN/hostname behavior) or isolate the `:5068` link on wired LAN with `TLS_VERIFY=0`. |
| **Local SIP Authentication (`:5061`)** | **FAIL (Open LAN Registrar)** | `on_rx_request_local()` replies `200 OK` to any `REGISTER` without a `401` Digest challenge, and `on_incoming_call()` has no source-IP ACL when `ASTERISK_IP` is unset. **Mandatory mitigation:** add `LOCAL_ALLOW_IP=192.168.31.77` ACL (and/or Digest auth) + host `ufw`/`nftables` rules. |
| **SIP/RTP Binding & Firewall** | **FAIL (Binds `0.0.0.0`)** | `udp_cfg.bound_addr` and `rtp_cfg` default to `0.0.0.0` (RTP port `4000`). **Mandatory mitigation:** bind to Pi's static LAN IP (`192.168.31.x`), allow UDP `5061` + RTP (`4000-4050`) **only** from `192.168.31.77` and `192.168.31.1`, and block all WAN forwarding. |
| **Secret Redaction in Logs** | **PASS (Code) / CONDITIONAL (Config)** | `jio_phase6_b2bua.c` never logs `SIP_PASSWORD` or `Authorization`. Enforce `LOG_LEVEL <= 3` in production so PJSIP does not print raw SIP `Authorization` headers. |
| **Least-Privilege Supervision** | **CONDITIONAL** | `jiofiber-bridge.service` runs as `User=root` for `unshare --uts`. Harden with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, or a dedicated user with `AmbientCapabilities=CAP_SYS_ADMIN` only. |
