#!/usr/bin/env python3
"""
tests/test_sip_mock.py — Phase 8.1 Hardened Regression Suite (AMD64 & ARM64)
Runs on 127.0.0.1 inside an isolated container (--network none). Zero live Jio network contact.
"""
import hashlib
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

B2BUA_BIN = sys.argv[1] if len(sys.argv) > 1 else "/work/artifacts/linux-amd64/bin/jio_phase6_b2bua"
REALM = "mh.wln.ims.jio.com"
USER = "910000000000@mh.wln.ims.jio.com"
PASS = "synth_jio_secret_81"
LOCAL_USER = "100"
LOCAL_PASS = "synth_local_secret_81"
NONCE = "phase81nonce123"

results = {
    "register_headers": False,
    "digest_auth_401_200": False,
    "yealink_register": False,
    "invalid_local_digest_rejected": False,
    "unauthorized_ip_rejected": False,
    "outbound_call_flow": False,
    "sdp_amr_negotiation": False,
    "rtp_two_way": False,
    "dtmf_relay": False,
    "bye_teardown": False,
    "tls_verify_rejects_untrusted": False,
    "credential_leakage_check": False,
}
metrics = {"yealink_rtp_rx": 0, "jio_rtp_rx": 0, "jio_dtmf_rx": 0, "rss_kb": 0, "cpu_sec": 0.0}


def md5hex(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def build_digest_hdr(user, password, realm, nonce, method, uri, qop="auth", nc="00000001", cnonce="ylcnonce1"):
    ha1 = md5hex(f"{user}:{realm}:{password}")
    ha2 = md5hex(f"{method}:{uri}")
    resp = md5hex(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    return (
        f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
        f'uri="{uri}", response="{resp}", cnonce="{cnonce}", nc={nc}, qop={qop}, algorithm=MD5'
    )


def parse_sip_headers(raw: str):
    lines = raw.split("\r\n")
    first = lines[0]
    hdrs = {}
    for ln in lines[1:]:
        if not ln:
            break
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return first, hdrs


def recv_sip_tls(conn: ssl.SSLSocket, buf: bytearray):
    while True:
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            head = buf[:idx].decode(errors="replace")
            m = re.search(r"Content-Length:\s*(\d+)", head, re.I)
            clen = int(m.group(1)) if m else 0
            total = idx + 4 + clen
            if len(buf) >= total:
                pkt = bytes(buf[:total])
                del buf[:total]
                return pkt.decode(errors="replace")
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)


def mock_jio_ims_server(certfile, keyfile, stop_ev):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 15068))
    srv.listen(4)
    srv.settimeout(0.5)

    while not stop_ev.is_set():
        try:
            raw_conn, _ = srv.accept()
        except socket.timeout:
            continue
        conn = ctx.wrap_socket(raw_conn, server_side=True)
        conn.settimeout(0.5)
        buf = bytearray()
        while not stop_ev.is_set():
            try:
                msg = recv_sip_tls(conn, buf)
            except socket.timeout:
                continue
            except Exception:
                break
            if not msg:
                break
            first, hdrs = parse_sip_headers(msg)
            via = hdrs.get("via", "")
            frm = hdrs.get("from", "")
            to = hdrs.get("to", "")
            cid = hdrs.get("call-id", "")
            cseq = hdrs.get("cseq", "")
            contact = hdrs.get("contact", "")
            ua = hdrs.get("user-agent", "")

            if first.startswith("REGISTER "):
                if "+sip.instance" in contact and "reg-id=1" in contact and "JUICEJFV" in ua:
                    results["register_headers"] = True
                auth = hdrs.get("authorization", "")
                if not auth:
                    resp = (
                        f"SIP/2.0 401 Unauthorized\r\n"
                        f"Via: {via}\r\nFrom: {frm}\r\nTo: {to};tag=jio401\r\n"
                        f"Call-ID: {cid}\r\nCSeq: {cseq}\r\n"
                        f'WWW-Authenticate: Digest realm="{REALM}", nonce="{NONCE}", qop="auth", algorithm=MD5\r\n'
                        f"Content-Length: 0\r\n\r\n"
                    )
                    conn.sendall(resp.encode())
                else:
                    m_u = re.search(r'username="([^"]+)"', auth)
                    m_r = re.search(r'response="([^"]+)"', auth)
                    m_nc = re.search(r'nc=([0-9a-fA-F]+)', auth)
                    m_cn = re.search(r'cnonce="([^"]+)"', auth)
                    m_uri = re.search(r'uri="([^"]+)"', auth)
                    if m_u and m_r and m_nc and m_cn and m_uri:
                        ha1 = md5hex(f"{m_u.group(1)}:{REALM}:{PASS}")
                        ha2 = md5hex(f"REGISTER:{m_uri.group(1)}")
                        exp = md5hex(f"{ha1}:{NONCE}:{m_nc.group(1)}:{m_cn.group(1)}:auth:{ha2}")
                        if exp == m_r.group(1):
                            results["digest_auth_401_200"] = True
                    resp = (
                        f"SIP/2.0 200 OK\r\n"
                        f"Via: {via}\r\nFrom: {frm}\r\nTo: {to};tag=jio200\r\n"
                        f"Call-ID: {cid}\r\nCSeq: {cseq}\r\n"
                        f"Contact: {contact};expires=60\r\nExpires: 60\r\nContent-Length: 0\r\n\r\n"
                    )
                    conn.sendall(resp.encode())

            elif first.startswith("INVITE "):
                if "+919876543210" in first and "AMR" in msg and "octet-align=1" in msg and "mode-set=" in msg:
                    results["sdp_amr_negotiation"] = True
                pt_m = re.search(r"a=rtpmap:(\d+)\s+AMR/8000", msg)
                amr_pt = pt_m.group(1) if pt_m else "96"
                dtmf_m = re.search(r"a=rtpmap:(\d+)\s+telephone-event/8000", msg)
                dtmf_pt = dtmf_m.group(1) if dtmf_m else "101"

                r180 = (
                    f"SIP/2.0 180 Ringing\r\nVia: {via}\r\nFrom: {frm}\r\n"
                    f"To: {to};tag=jioinv1\r\nCall-ID: {cid}\r\nCSeq: {cseq}\r\n"
                    f"Contact: <sip:127.0.0.1:15068;transport=tls>\r\nContent-Length: 0\r\n\r\n"
                )
                conn.sendall(r180.encode())
                time.sleep(0.05)

                sdp_ans = (
                    "v=0\r\no=jio 1 1 IN IP4 127.0.0.1\r\ns=jio\r\n"
                    "c=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                    f"m=audio 16002 RTP/AVP {amr_pt} {dtmf_pt}\r\n"
                    f"a=rtpmap:{amr_pt} AMR/8000\r\n"
                    f"a=fmtp:{amr_pt} octet-align=1;mode-set=0,1,2,3,4,5,6,7\r\n"
                    f"a=rtpmap:{dtmf_pt} telephone-event/8000\r\n"
                    "a=sendrecv\r\n"
                )
                r200 = (
                    f"SIP/2.0 200 OK\r\nVia: {via}\r\nFrom: {frm}\r\n"
                    f"To: {to};tag=jioinv1\r\nCall-ID: {cid}\r\nCSeq: {cseq}\r\n"
                    f"Contact: <sip:127.0.0.1:15068;transport=tls>\r\n"
                    f"Content-Type: application/sdp\r\nContent-Length: {len(sdp_ans)}\r\n\r\n{sdp_ans}"
                )
                conn.sendall(r200.encode())

                pm = re.search(r"m=audio\s+(\d+)\s+RTP/AVP", msg)
                if pm:
                    b2bua_up_rtp = int(pm.group(1))
                    threading.Thread(
                        target=jio_rtp_responder, args=(b2bua_up_rtp, int(amr_pt), int(dtmf_pt), stop_ev), daemon=True
                    ).start()

            elif first.startswith("BYE "):
                results["bye_teardown"] = True
                r200 = (
                    f"SIP/2.0 200 OK\r\nVia: {via}\r\nFrom: {frm}\r\n"
                    f"To: {to}\r\nCall-ID: {cid}\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
                )
                conn.sendall(r200.encode())
        conn.close()
    srv.close()


def jio_rtp_responder(target_port, amr_pt, dtmf_pt, stop_ev):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 16002))
    s.settimeout(0.1)
    amr_payload = bytes([0xF0, 0x3C]) + bytes(30)
    seq = 1
    ts = 160
    while not stop_ev.is_set():
        hdr = struct.pack("!BBHII", 0x80, amr_pt, seq, ts, 0x22222222)
        s.sendto(hdr + amr_payload, ("127.0.0.1", target_port))
        seq += 1
        ts += 160
        try:
            while True:
                pkt, _ = s.recvfrom(2048)
                if len(pkt) >= 12:
                    pt = pkt[1] & 0x7F
                    if pt == dtmf_pt:
                        metrics["jio_dtmf_rx"] += 1
                        results["dtmf_relay"] = True
                    else:
                        metrics["jio_rtp_rx"] += 1
        except socket.timeout:
            pass
        time.sleep(0.02)
    s.close()


def run_test():
    with tempfile.TemporaryDirectory() as td:
        cert = os.path.join(td, "jio.crt")
        key = os.path.join(td, "jio.key")
        jio_pw_file = os.path.join(td, "jio_pw.secret")
        loc_pw_file = os.path.join(td, "loc_pw.secret")
        with open(jio_pw_file, "w") as f:
            f.write(PASS + "\n")
        with open(loc_pw_file, "w") as f:
            f.write(LOCAL_PASS + "\n")
        os.chmod(jio_pw_file, 0o600)
        os.chmod(loc_pw_file, 0o600)

        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=jiofiber.local.html"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        stop_ev = threading.Event()
        t_jio = threading.Thread(target=mock_jio_ims_server, args=(cert, key, stop_ev), daemon=True)
        t_jio.start()

        env = os.environ.copy()
        env.update({
            "BIND_IP": "127.0.0.1",
            "LOCAL_PORT": "15061",
            "RTP_PORT": "4000",
            "LOCAL_REGISTRAR": "1",
            "LOCAL_ALLOW_IP": "127.0.0.1",
            "LOCAL_AUTH_USER": LOCAL_USER,
            "LOCAL_AUTH_PASS_FILE": loc_pw_file,
            "SIP_REALM": REALM,
            "PUBLIC_ID": f"sip:+{USER}",
            "SIP_AUTH_USER": USER,
            "SIP_PASSWORD_FILE": jio_pw_file,
            "UP_REG_URI": f"sip:{REALM};transport=tls",
            "UP_PROXY": "sip:127.0.0.1:15068;transport=tls;lr",
            "DEST_TO_UPSTREAM_TMPL": f"sip:{{user}}@{REALM};transport=tls",
            "UUID": "00000000-0000-1000-8000-00001AE07D9A",
            "USER_AGENT": "JUICEJFV-1.3.32",
            "ENABLE_WIDEBAND": "0",
            "LOG_LEVEL": "3",
        })

        log_path = os.path.join(td, "b2bua_mock.log")
        log_f = open(log_path, "w")
        proc = subprocess.Popen([B2BUA_BIN], env=env, stdout=log_f, stderr=subprocess.STDOUT)
        leak_found = False
        try:
            deadline = time.time() + 6.0
            while time.time() < deadline and not results["digest_auth_401_200"]:
                time.sleep(0.1)

            # Check /proc/<pid>/cmdline and /proc/<pid>/environ for secret leakage
            for pfile in (f"/proc/{proc.pid}/cmdline", f"/proc/{proc.pid}/environ"):
                try:
                    raw = open(pfile, "rb").read().decode(errors="replace")
                    if PASS in raw or LOCAL_PASS in raw:
                        leak_found = True
                except Exception:
                    pass

            try:
                with open(f"/proc/{proc.pid}/status") as f:
                    for ln in f:
                        if ln.startswith("VmRSS:"):
                            metrics["rss_kb"] = int(ln.split()[1])
            except Exception:
                pass

            ysock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ysock.bind(("127.0.0.1", 15070))
            ysock.settimeout(2.0)

            # 1. Unauthenticated REGISTER -> expect 401 Digest challenge
            reg1 = (
                "REGISTER sip:127.0.0.1:15061 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 127.0.0.1:15070;branch=z9hG4bKylreg1;rport\r\n"
                "From: <sip:100@127.0.0.1>;tag=yl1\r\nTo: <sip:100@127.0.0.1>\r\n"
                "Call-ID: ylreg-1@127.0.0.1\r\nCSeq: 1 REGISTER\r\n"
                "Contact: <sip:100@127.0.0.1:15070>\r\nExpires: 300\r\nContent-Length: 0\r\n\r\n"
            )
            ysock.sendto(reg1.encode(), ("127.0.0.1", 15061))
            data, _ = ysock.recvfrom(4096)
            txt = data.decode(errors="replace")
            m_n = re.search(r'nonce="([^"]+)"', txt)
            m_rlm = re.search(r'realm="([^"]+)"', txt)
            loc_nonce = m_n.group(1) if m_n else ""
            loc_realm = m_rlm.group(1) if m_rlm else "jio-b2bua.local"

            # 2. Invalid local Digest -> must return 401
            bad_auth = build_digest_hdr(LOCAL_USER, "WRONG_PASS", loc_realm, loc_nonce, "REGISTER", "sip:127.0.0.1:15061")
            reg_bad = (
                "REGISTER sip:127.0.0.1:15061 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 127.0.0.1:15070;branch=z9hG4bKylregbad;rport\r\n"
                "From: <sip:100@127.0.0.1>;tag=yl1\r\nTo: <sip:100@127.0.0.1>\r\n"
                "Call-ID: ylreg-1@127.0.0.1\r\nCSeq: 2 REGISTER\r\n"
                f"Authorization: {bad_auth}\r\n"
                "Contact: <sip:100@127.0.0.1:15070>\r\nExpires: 300\r\nContent-Length: 0\r\n\r\n"
            )
            ysock.sendto(reg_bad.encode(), ("127.0.0.1", 15061))
            data, _ = ysock.recvfrom(4096)
            if b"401 Unauthorized" in data:
                results["invalid_local_digest_rejected"] = True

            # 3. Valid local Digest -> 200 OK
            good_auth = build_digest_hdr(LOCAL_USER, LOCAL_PASS, loc_realm, loc_nonce, "REGISTER", "sip:127.0.0.1:15061")
            reg_ok = (
                "REGISTER sip:127.0.0.1:15061 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 127.0.0.1:15070;branch=z9hG4bKylregok;rport\r\n"
                "From: <sip:100@127.0.0.1>;tag=yl1\r\nTo: <sip:100@127.0.0.1>\r\n"
                "Call-ID: ylreg-1@127.0.0.1\r\nCSeq: 3 REGISTER\r\n"
                f"Authorization: {good_auth}\r\n"
                "Contact: <sip:100@127.0.0.1:15070>\r\nExpires: 300\r\nContent-Length: 0\r\n\r\n"
            )
            ysock.sendto(reg_ok.encode(), ("127.0.0.1", 15061))
            data, _ = ysock.recvfrom(4096)
            if b"200 OK" in data:
                results["yealink_register"] = True

            # 4. Outbound INVITE with valid Digest Auth
            inv_auth = build_digest_hdr(LOCAL_USER, LOCAL_PASS, loc_realm, loc_nonce, "INVITE", "sip:9876543210@127.0.0.1:15061")
            sdp_yl = (
                "v=0\r\no=yealink 1 1 IN IP4 127.0.0.1\r\ns=SIP Call\r\n"
                "c=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                "m=audio 16000 RTP/AVP 0 101\r\n"
                "a=rtpmap:0 PCMU/8000\r\n"
                "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"
                "a=sendrecv\r\n"
            )
            inv = (
                "INVITE sip:9876543210@127.0.0.1:15061 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 127.0.0.1:15070;branch=z9hG4bKylinv1;rport\r\n"
                "From: <sip:100@127.0.0.1>;tag=ylc1\r\n"
                "To: <sip:9876543210@127.0.0.1:15061>\r\n"
                "Call-ID: ylinv-1@127.0.0.1\r\nCSeq: 1 INVITE\r\n"
                f"Authorization: {inv_auth}\r\n"
                "Contact: <sip:100@127.0.0.1:15070>\r\n"
                f"Content-Type: application/sdp\r\nContent-Length: {len(sdp_yl)}\r\n\r\n{sdp_yl}"
            )
            ysock.sendto(inv.encode(), ("127.0.0.1", 15061))

            b2bua_loc_rtp = None
            to_tag = "b2bua1"
            t_wait = time.time() + 4.0
            while time.time() < t_wait:
                try:
                    pkt, _ = ysock.recvfrom(4096)
                except socket.timeout:
                    continue
                txt = pkt.decode(errors="replace")
                if "200 OK" in txt.splitlines()[0] and "INVITE" in txt:
                    results["outbound_call_flow"] = True
                    m_to = re.search(r"To:[^\r\n]*;tag=([^\r\n;]+)", txt, re.I)
                    if m_to:
                        to_tag = m_to.group(1).strip()
                    m_rtp = re.search(r"m=audio\s+(\d+)\s+RTP/AVP", txt)
                    if m_rtp:
                        b2bua_loc_rtp = int(m_rtp.group(1))
                    ack = (
                        "ACK sip:9876543210@127.0.0.1:15061 SIP/2.0\r\n"
                        "Via: SIP/2.0/UDP 127.0.0.1:15070;branch=z9hG4bKylack1;rport\r\n"
                        "From: <sip:100@127.0.0.1>;tag=ylc1\r\n"
                        f"To: <sip:9876543210@127.0.0.1:15061>;tag={to_tag}\r\n"
                        "Call-ID: ylinv-1@127.0.0.1\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
                    )
                    ysock.sendto(ack.encode(), ("127.0.0.1", 15061))
                    break

            if b2bua_loc_rtp:
                rsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                rsock.bind(("127.0.0.1", 16000))
                rsock.settimeout(0.05)
                for seq in range(1, 21):
                    hdr = struct.pack("!BBHII", 0x80, 0, seq, seq * 160, 0x11111111)
                    rsock.sendto(hdr + b"\xff" * 160, ("127.0.0.1", b2bua_loc_rtp))
                    if seq in (10, 11, 12):
                        dhdr = struct.pack("!BBHII", 0x80, 101, 100 + seq, 2000, 0x11111111)
                        end_bit = 0x80 if seq == 12 else 0x00
                        rsock.sendto(dhdr + struct.pack("!BBH", 5, end_bit | 10, 320), ("127.0.0.1", b2bua_loc_rtp))
                    for _ in range(5):
                        try:
                            rpkt, _ = rsock.recvfrom(2048)
                            if len(rpkt) >= 12:
                                metrics["yealink_rtp_rx"] += 1
                        except socket.timeout:
                            break
                    time.sleep(0.02)
                rsock.close()
                time.sleep(0.5)
                if metrics["yealink_rtp_rx"] > 0 and metrics["jio_rtp_rx"] > 0:
                    results["rtp_two_way"] = True

            bye = (
                "BYE sip:9876543210@127.0.0.1:15061 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 127.0.0.1:15070;branch=z9hG4bKylbye1;rport\r\n"
                "From: <sip:100@127.0.0.1>;tag=ylc1\r\n"
                f"To: <sip:9876543210@127.0.0.1:15061>;tag={to_tag}\r\n"
                "Call-ID: ylinv-1@127.0.0.1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
            )
            ysock.sendto(bye.encode(), ("127.0.0.1", 15061))
            time.sleep(0.4)
            ysock.close()

            try:
                with open(f"/proc/{proc.pid}/stat") as f:
                    st = f.read().split()
                    ticks = int(st[13]) + int(st[14])
                    metrics["cpu_sec"] = round(ticks / os.sysconf("SC_CLK_TCK"), 3)
            except Exception:
                pass
        finally:
            stop_ev.set()
            proc.kill()
            proc.wait(timeout=2)
            log_f.close()
            t_jio.join(timeout=2)

        log_text = open(log_path, errors="replace").read()
        if PASS in log_text or LOCAL_PASS in log_text:
            leak_found = True
        results["credential_leakage_check"] = not leak_found

        # 5. Unauthorized IP rejection (LOCAL_ALLOW_IP=192.0.2.99, send from 127.0.0.1 -> expect 403)
        stop_ev_acl = threading.Event()
        t_acl = threading.Thread(target=mock_jio_ims_server, args=(cert, key, stop_ev_acl), daemon=True)
        t_acl.start()
        env_acl = env.copy()
        env_acl["LOCAL_ALLOW_IP"] = "192.0.2.99"
        env_acl["LOCAL_PORT"] = "15063"
        env_acl["RTP_PORT"] = "4060"
        with open(os.path.join(td, "b2bua_acl.log"), "w") as lf_acl:
            p_acl = subprocess.Popen([B2BUA_BIN], env=env_acl, stdout=lf_acl, stderr=subprocess.STDOUT)
            s_acl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s_acl.settimeout(0.5)
            acl_deadline = time.time() + 6.0
            while time.time() < acl_deadline:
                s_acl.sendto((
                    "REGISTER sip:127.0.0.1:15063 SIP/2.0\r\n"
                    "Via: SIP/2.0/UDP 127.0.0.1:15071;branch=z9hG4bKacl1;rport\r\n"
                    "From: <sip:100@127.0.0.1>;tag=acl1\r\nTo: <sip:100@127.0.0.1>\r\n"
                    "Call-ID: acl-1@127.0.0.1\r\nCSeq: 1 REGISTER\r\n"
                    "Contact: <sip:100@127.0.0.1:15071>\r\nExpires: 60\r\nContent-Length: 0\r\n\r\n"
                ).encode(), ("127.0.0.1", 15063))
                try:
                    r_acl, _ = s_acl.recvfrom(4096)
                    if b"403 Forbidden" in r_acl:
                        results["unauthorized_ip_rejected"] = True
                        break
                except socket.timeout:
                    pass
            s_acl.close()
            p_acl.kill()
            p_acl.wait(timeout=2)
        stop_ev_acl.set()
        t_acl.join(timeout=2)

        # 6. TLS_VERIFY=1 rejects untrusted self-signed cert
        stop_ev2 = threading.Event()
        threading.Thread(target=mock_jio_ims_server, args=(cert, key, stop_ev2), daemon=True).start()
        env2 = env.copy()
        env2["TLS_VERIFY"] = "1"
        env2["LOCAL_PORT"] = "15062"
        env2["RTP_PORT"] = "4080"
        saved_auth = results["digest_auth_401_200"]
        results["digest_auth_401_200"] = False
        with open(os.path.join(td, "b2bua_tls_verify.log"), "w") as lf2:
            p2 = subprocess.Popen([B2BUA_BIN], env=env2, stdout=lf2, stderr=subprocess.STDOUT)
            time.sleep(1.5)
            p2.kill()
            p2.wait(timeout=2)
        stop_ev2.set()
        results["tls_verify_rejects_untrusted"] = not results["digest_auth_401_200"]
        results["digest_auth_401_200"] = saved_auth

        print("METRICS:", metrics, flush=True)
        for k, v in results.items():
            print(f"[SIP_MOCK] {k}: {'PASS' if v else 'FAIL'}", flush=True)
        if not all(results.values()):
            sys.exit(1)


if __name__ == "__main__":
    run_test()
