#!/usr/bin/env python3
"""
tests/test_bind_31_2.py — Verify static aarch64-linux-musl binary binds strictly to 192.168.31.2
Inside isolated --network none container after `ip addr add 192.168.31.2/24 dev lo`.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else "/work/artifacts/openwrt-arm64-musl/bin/jio_phase6_b2bua_musl.stripped"


def main():
    with tempfile.TemporaryDirectory() as td:
        pw_jio = os.path.join(td, "jio.secret")
        pw_loc = os.path.join(td, "loc.secret")
        open(pw_jio, "w").write("synth_jio_bind_test\n")
        open(pw_loc, "w").write("synth_loc_bind_test\n")

        env = os.environ.copy()
        env.update({
            "BIND_IP": "192.168.31.2",
            "LOCAL_PORT": "5061",
            "RTP_PORT": "4000",
            "LOCAL_REGISTRAR": "1",
            "LOCAL_ALLOW_IP": "192.168.31.2",
            "LOCAL_AUTH_USER": "100",
            "LOCAL_AUTH_PASS_FILE": pw_loc,
            "SIP_REALM": "mh.wln.ims.jio.com",
            "PUBLIC_ID": "sip:+910000000000@mh.wln.ims.jio.com",
            "SIP_AUTH_USER": "910000000000@mh.wln.ims.jio.com",
            "SIP_PASSWORD_FILE": pw_jio,
            "UP_REG_URI": "sip:mh.wln.ims.jio.com;transport=tls",
            "UP_PROXY": "sip:127.0.0.1:15068;transport=tls;lr",
            "LOG_LEVEL": "3",
        })

        log_f = open(os.path.join(td, "bind.log"), "w")
        proc = subprocess.Popen([BIN], env=env, stdout=log_f, stderr=subprocess.STDOUT)
        try:
            ss_out = ""
            for _ in range(25):
                time.sleep(0.25)
                ss_out = subprocess.check_output(["ss", "-ulnp"], text=True)
                if "192.168.31.2:5061" in ss_out:
                    break
            print("=== ss -ulnp ===")
            print(ss_out.strip())
            bound_ok = "192.168.31.2:5061" in ss_out and "0.0.0.0:5061" not in ss_out

            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("192.168.31.2", 15077))
            s.settimeout(2.0)
            s.sendto((
                "REGISTER sip:192.168.31.2:5061 SIP/2.0\r\n"
                "Via: SIP/2.0/UDP 192.168.31.2:15077;branch=z9hG4bKbind1;rport\r\n"
                "From: <sip:100@192.168.31.2>;tag=b1\r\nTo: <sip:100@192.168.31.2>\r\n"
                "Call-ID: bind1@192.168.31.2\r\nCSeq: 1 REGISTER\r\n"
                "Contact: <sip:100@192.168.31.2:15077>\r\nExpires: 60\r\nContent-Length: 0\r\n\r\n"
            ).encode(), ("192.168.31.2", 5061))
            resp, _ = s.recvfrom(4096)
            s.close()
            sip_ok = b"401 Unauthorized" in resp
            print(f"[BIND_TEST] bound_192.168.31.2_5061: {'PASS' if bound_ok else 'FAIL'}")
            print(f"[BIND_TEST] sip_401_on_192.168.31.2: {'PASS' if sip_ok else 'FAIL'}")
            if not (bound_ok and sip_ok):
                sys.exit(1)
        finally:
            proc.kill()
            proc.wait(timeout=2)
            log_f.close()


if __name__ == "__main__":
    main()
