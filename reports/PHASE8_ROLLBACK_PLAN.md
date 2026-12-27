# Phase 8 Rollback Plan & Windows Dependencies

## 1. Dependencies on Existing Windows Asterisk Setup
- **Existing Production Chain (Untouched):**
  `Yealink T31P (192.168.31.77) ↔ Windows SIP/RTP Relay (192.168.31.172) ↔ WSL2 Asterisk ↔ Jio SIP Engine ↔ Jio Router (192.168.31.1)`
- **Shared Router Constraint:** Jio's router/IMS enforces a single active session per whitelisted device/line identity. **Never** run the ARM64 gateway and the Windows Jio SIP engine simultaneously with the same identity.
- **Preservation Rule:** Do **not** uninstall, overwrite, or modify the Windows `.env`, WSL2 `jio-sip` container, Asterisk configs, `win_asterisk_relay.py`, or Yealink Account 1 during initial Pi staging.

---

## 2. Safe Side-by-Side Staging (Zero Impact on Account 1)
1. Back up Yealink T31P configuration (`.cfg`) before any future cutover.
2. Pre-stage the ARM64 binary, `systemd` unit, firewall rules, and `journald` config on the Pi **while `jiofiber-phase6` service is stopped**.
3. For initial live test (only after explicit approval), temporarily pause the Windows Jio SIP engine and test using **Yealink Account 2** pointing to `<PI_LAN_IP>:5061`, leaving Account 1 (`192.168.31.172:5060`) intact.

---

## 3. Instant Rollback Procedure (If Any Live Issue Occurs)
1. On the ARM64 Pi: `sudo systemctl stop jiofiber-phase6 jiofiber-health.timer && sudo systemctl disable jiofiber-phase6`
2. On Yealink T31P (`192.168.31.77`): Disable Account 2 (or restore backed-up `.cfg` so Account 1 points to `192.168.31.172:5060`).
3. On Windows PC (`192.168.31.172`): Start the existing Windows/WSL2 Jio SIP + Asterisk + `win_asterisk_relay.py` stack and confirm `Registered` on Yealink Account 1.
4. **Rollback Verification:** Confirm `200 OK` registration on Windows Jio SIP engine and place 1 test call.
