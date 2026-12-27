# Security Review & `dtechterminal/jiofiber-sip-proxy` Comparison

## 1. Security Findings (`src/jio_phase6_b2bua.c`)

| Control Area | Status | Finding & Recommendation |
|---|---|---|
| **TLS Certificate Verification** | **WARN / Configurable** | `TLS_VERIFY` defaults to `0` (`PJ_FALSE`) because Jio's `:5068` router cert is self-signed without SAN (`CN=jiofiber.local.html`). For hardened deployment, import the router's X.509 cert into the OS/PJSIP CA trust store and enable `TLS_VERIFY=1` if hostname/CN validation succeeds. |
| **Local SIP Authentication** | **WARN (Open LAN Registrar)** | When `LOCAL_REGISTRAR=1`, `on_rx_request_local()` accepts `REGISTER` without a `401` Digest challenge, and `on_incoming_call()` does not enforce a source-IP ACL unless `ASTERISK_IP` is set. **Must** bind/firewall UDP `5061` strictly to LAN (`192.168.31.77`) or add Digest auth + `LOCAL_ALLOW_IP` before production use. |
| **Secret Redaction** | **PASS (No Secrets Logged)** | `jio_phase6_b2bua.c` never prints `SIP_PASSWORD` or `Authorization` headers to stdout/stderr. Only `LOG_LEVEL <= 3` should be used in production so PJSIP does not dump raw SIP `Authorization` headers. |
| **RTP Port Binding** | **WARN (Default Port `4000`)** | `jio_phase6_b2bua.c` currently uses PJSUA's default RTP base port (`4000`) on `0.0.0.0` (verified in mock log: `local RTP port 4000`). Add explicit `rtp_cfg.port` / `rtp_cfg.bound_addr` and firewall RTP ports to LAN/router only. |

---

## 2. Comparison vs `dtechterminal/jiofiber-sip-proxy`
- **`dtechterminal/jiofiber-sip-proxy`** includes automated ONT/router self-provisioning and credential discovery from the Jio ONT.
- **Our Phase 6 Gateway (`jio_phase6_b2bua` + `jiofiber-bridge`):**
  - **Does NOT** import ONT takeover, router root/memory scraping, or automatic OTP/ONT modification behavior.
  - Uses standard `JFC-pjproject` (`jfc-rustone-2.17`) + `pjproject-jiofiber.patch` + `opencore-amr` + `vo-amrwbenc`, with explicit `on_dtmf_digit` RFC 2833 relay, `20 ms` G.711/AMR framing, and standalone local Yealink registration (`LOCAL_REGISTRAR=1`) or Asterisk trunk mode.
