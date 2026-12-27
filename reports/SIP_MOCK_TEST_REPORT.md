# SIP, TLS, RTP & DTMF Mock Test Report

**Test Suite:** `tests/test_sip_mock.py`  
**Target Binary:** `artifacts/linux-amd64/bin/jio_phase6_b2bua` (built on `JFC-pjproject` `jfc-rustone-2.17` + `pjproject-jiofiber.patch`)  
**Environment:** Isolated Docker `--network none` loopback (`127.0.0.1:15061` UDP local, `127.0.0.1:15068` TLS mock Jio IMS). Zero live Jio IMS contact.

---

## Individual Test Results

| Test Case | Status | Observed Evidence |
|---|---|---|
| **Upstream TLS `REGISTER` & IMS Headers (`register_headers`)** | **PASS** | Sent `REGISTER sip:mh.wln.ims.jio.com;transport=tls` with `User-Agent: JUICEJFV-1.3.32`, `+sip.instance="<00000000-0000-1000-8000-00001AE07D9A>"`, and `reg-id=1`. |
| **Digest Auth `401` → `200 OK` (`digest_auth_401_200`)** | **PASS** | Responded to `401 Unauthorized` (`qop="auth", algorithm=MD5`) with valid MD5 `Authorization` digest and received `200 OK`. |
| **Yealink Local `REGISTER` (`yealink_register`)** | **PASS** | Mock Yealink UDP endpoint (`127.0.0.1:15070`) registered to `127.0.0.1:15061` and received `200 OK`. |
| **Outbound Call Flow (`outbound_call_flow`)** | **PASS** | Mock Yealink dialed `9876543210`; B2BUA normalized to `+919876543210`, forwarded `100 Trying`, `180 Ringing`, `200 OK`, and `ACK`. |
| **SDP AMR Negotiation (`sdp_amr_negotiation`)** | **PASS** | Upstream `INVITE` SDP offered `AMR/8000` with `octet-align=1;mode-set=0,1,2,3,4,5,6,7`; Yealink leg negotiated `PCMU/8000` + `telephone-event/8000`. |
| **Two-Way RTP Transcoding (`rtp_two_way`)** | **PASS** | Mock Yealink received `100` `PCMU` RTP packets; Mock Jio IMS received `114` `AMR` RTP packets (`ptime=20`). |
| **RFC 2833 DTMF Relay (`dtmf_relay`)** | **PASS** | `on_dtmf_digit` fired (`Relaying RFC2833 DTMF '5' from call 0 -> 1`) and Mock Jio IMS received `12` `telephone-event` RTP packets. |
| **Call Teardown (`bye_teardown`)** | **PASS** | Yealink `BYE` propagated to upstream TLS leg and received `200 OK`. |
| **Live Jio IMS Registration & Live Calls** | **NOT TESTED** | Protected by Phase 6 safety rules; requires explicit user approval. |

## Resource Metrics (Loopback Call)
- **RSS Memory (`VmRSS`):** `9,816 KB` (~`9.6 MB`)
