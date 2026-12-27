#!/usr/bin/env sh
set -eu

BIN=/work/artifacts/openwrt-arm64-musl/bin/jio_phase6_b2bua_musl_failclosed.stripped
mkdir -p /tmp/sec_int
chmod 755 /tmp/sec_int

cat > /tmp/sec_int/ext.cnf << 'EOF'
subjectAltName = IP:127.0.0.1,DNS:mock-ims.local
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF
openssl genrsa -out /tmp/sec_int/ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key /tmp/sec_int/ca.key -sha256 -days 1 -subj '/CN=Mock-Trusted-CA' -out /tmp/sec_int/ca.crt 2>/dev/null
openssl genrsa -out /tmp/sec_int/other_ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key /tmp/sec_int/other_ca.key -sha256 -days 1 -subj '/CN=Mock-Untrusted-CA' -out /tmp/sec_int/other_ca.crt 2>/dev/null
openssl genrsa -out /tmp/sec_int/srv.key 2048 2>/dev/null
openssl req -new -key /tmp/sec_int/srv.key -subj '/CN=mock-ims.local' -out /tmp/sec_int/srv.csr 2>/dev/null
openssl x509 -req -in /tmp/sec_int/srv.csr -CA /tmp/sec_int/ca.crt -CAkey /tmp/sec_int/ca.key -CAcreateserial -out /tmp/sec_int/srv.crt -days 1 -sha256 -extfile /tmp/sec_int/ext.cnf 2>/dev/null
chmod 644 /tmp/sec_int/*.crt

printf 'synth_int_loc_99\n' > /tmp/sec_int/loc.secret
printf 'synth_int_ims_99\n' > /tmp/sec_int/ims.secret
: > /tmp/sec_int/empty.secret
chmod 644 /tmp/sec_int/loc.secret /tmp/sec_int/ims.secret /tmp/sec_int/empty.secret

# 1. Fail-closed checks: missing CA, missing secret, empty secret
set +e
TLS_VERIFY=1 TLS_CA_FILE=/tmp/sec_int/no_ca.crt LOCAL_AUTH_USER=u LOCAL_AUTH_PASS_FILE=/tmp/sec_int/loc.secret SIP_PASSWORD_FILE=/tmp/sec_int/ims.secret "$BIN" >/tmp/sec_int/f1.log 2>&1
RC_NOCA=$?
TLS_VERIFY=1 TLS_CA_FILE=/tmp/sec_int/ca.crt LOCAL_AUTH_USER=u LOCAL_AUTH_PASS_FILE=/tmp/sec_int/no.secret SIP_PASSWORD_FILE=/tmp/sec_int/ims.secret "$BIN" >/tmp/sec_int/f2.log 2>&1
RC_NOSEC=$?
TLS_VERIFY=1 TLS_CA_FILE=/tmp/sec_int/ca.crt LOCAL_AUTH_USER=u LOCAL_AUTH_PASS_FILE=/tmp/sec_int/empty.secret SIP_PASSWORD_FILE=/tmp/sec_int/ims.secret "$BIN" >/tmp/sec_int/f3.log 2>&1
RC_EMPSEC=$?
set -e
echo "FAIL_CLOSED_NOCA=$RC_NOCA NOSEC=$RC_NOSEC EMPSEC=$RC_EMPSEC"
test "$RC_NOCA" -ne 0 && test "$RC_NOSEC" -ne 0 && test "$RC_EMPSEC" -ne 0

# 2. Start mock TLS upstream on 127.0.0.1:15068
python3 - << 'PY' &
import ssl, socket, re, time
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/tmp/sec_int/srv.crt', '/tmp/sec_int/srv.key')
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 15068))
srv.listen(5)
srv.settimeout(16)
end = time.time() + 16
while time.time() < end:
    try:
        c, _ = srv.accept()
    except socket.timeout:
        break
    try:
        sc = ctx.wrap_socket(c, server_side=True)
        sc.settimeout(2)
        buf = b''
        while True:
            d = sc.recv(4096)
            if not d: break
            buf += d
            if b'\r\n\r\n' in buf:
                hdr = buf.decode(errors='replace')
                if 'REGISTER ' in hdr:
                    via = [v.strip() for v in re.findall(r'^Via:.*$', hdr, re.M)]
                    frm = re.search(r'^From:.*$', hdr, re.M).group(0).strip()
                    to = re.search(r'^To:.*$', hdr, re.M).group(0).strip()
                    cid = re.search(r'^Call-ID:.*$', hdr, re.M).group(0).strip()
                    cseq = re.search(r'^CSeq:.*$', hdr, re.M).group(0).strip()
                    sc.sendall(('SIP/2.0 200 OK\r\n' + '\r\n'.join(via) + f'\r\n{frm}\r\n{to};tag=m1\r\n{cid}\r\n{cseq}\r\nExpires: 3600\r\nContent-Length: 0\r\n\r\n').encode())
                buf = b''
        sc.close()
    except Exception:
        pass
srv.close()
PY
SRV_PID=$!
sleep 1

# 3. Untrusted CA check (TLS_VERIFY=1 default)
TLS_CA_FILE=/tmp/sec_int/other_ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 \
LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_u LOCAL_AUTH_PASS_FILE=/tmp/sec_int/loc.secret \
UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' UP_REG_URI='sip:mock-ims.local;transport=tls' \
SIP_REALM=mock-ims.local PUBLIC_ID='sip:+910000000000@mock-ims.local' \
SIP_AUTH_USER='+910000000000@mock-ims.local' SIP_PASSWORD_FILE=/tmp/sec_int/ims.secret \
LOG_LEVEL=3 "$BIN" >/tmp/sec_int/untrusted.log 2>&1 &
PID_U=$!
sleep 2
kill -9 $PID_U 2>/dev/null || true
grep 'PJSIP_TLS_ECERTVERIF' /tmp/sec_int/untrusted.log | head -n 1

# 4. Trusted CA + ACL + Digest + Explicit Disable checks
TLS_CA_FILE=/tmp/sec_int/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 \
LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_u LOCAL_AUTH_PASS_FILE=/tmp/sec_int/loc.secret \
UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' UP_REG_URI='sip:mock-ims.local;transport=tls' \
SIP_REALM=mock-ims.local PUBLIC_ID='sip:+910000000000@mock-ims.local' \
SIP_AUTH_USER='+910000000000@mock-ims.local' SIP_PASSWORD_FILE=/tmp/sec_int/ims.secret \
LOG_LEVEL=3 "$BIN" >/tmp/sec_int/trusted.log 2>&1 &
PID_T=$!
sleep 2

python3 - << 'PY'
import socket, hashlib, re

# Unauthorized source IP 127.0.0.2 -> 403 Forbidden
s_bad = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s_bad.settimeout(2.0)
s_bad.bind(('127.0.0.2', 0))
bp = s_bad.getsockname()[1]
reg_bad = f"REGISTER sip:127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.2:{bp};branch=z9hG4bKb1;rport\r\nMax-Forwards: 70\r\nFrom: <sip:synth_u@127.0.0.1>;tag=b1\r\nTo: <sip:synth_u@127.0.0.1>\r\nCall-ID: acl1@127.0.0.2\r\nCSeq: 1 REGISTER\r\nContact: <sip:synth_u@127.0.0.2:{bp}>\r\nExpires: 120\r\nContent-Length: 0\r\n\r\n"
s_bad.sendto(reg_bad.encode(), ('127.0.0.1', 15061))
d_bad, _ = s_bad.recvfrom(4096)
print("ACL_UNAUTH_IP:", d_bad.decode().splitlines()[0])
assert "403 Forbidden" in d_bad.decode().splitlines()[0]
s_bad.close()

# Authorized IP 127.0.0.1 -> 401 -> valid cnonce-first Digest -> 200 OK; bad response -> 401
s_ok = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s_ok.settimeout(2.0)
s_ok.bind(('127.0.0.1', 0))
op = s_ok.getsockname()[1]
def send_reg(cseq, auth=""):
    h = f"REGISTER sip:127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{op};branch=z9hG4bKo{cseq};rport\r\nMax-Forwards: 70\r\nFrom: <sip:synth_u@127.0.0.1>;tag=o1\r\nTo: <sip:synth_u@127.0.0.1>\r\nCall-ID: ok1@127.0.0.1\r\nCSeq: {cseq} REGISTER\r\nContact: <sip:synth_u@127.0.0.1:{op}>\r\nExpires: 120\r\n"
    if auth: h += auth + "\r\n"
    h += "Content-Length: 0\r\n\r\n"
    s_ok.sendto(h.encode(), ('127.0.0.1', 15061))
    d, _ = s_ok.recvfrom(4096)
    return d.decode()

r0 = send_reg(1)
print("DIGEST_CHALLENGE:", r0.splitlines()[0])
assert "401" in r0.splitlines()[0]
realm = re.search(r'realm="([^"]+)"', r0).group(1)
nonce = re.search(r'nonce="([^"]+)"', r0).group(1)
ha1 = hashlib.md5(f"synth_u:{realm}:synth_int_loc_99".encode()).hexdigest()
ha2 = hashlib.md5(b"REGISTER:sip:127.0.0.1").hexdigest()
resp = hashlib.md5(f"{ha1}:{nonce}:00000001:cn99:auth:{ha2}".encode()).hexdigest()
r1 = send_reg(2, f'Authorization: Digest username="synth_u", realm="{realm}", cnonce="cn99", nonce="{nonce}", uri="sip:127.0.0.1", response="{resp}", qop=auth, nc=00000001, algorithm=MD5')
print("DIGEST_VALID_CNONCE_FIRST:", r1.splitlines()[0])
assert "200 OK" in r1.splitlines()[0]
r2 = send_reg(3, f'Authorization: Digest username="synth_u", realm="{realm}", cnonce="cn99", nonce="{nonce}", uri="sip:127.0.0.1", response="00000000000000000000000000000000", qop=auth, nc=00000001, algorithm=MD5')
print("DIGEST_INVALID_RESP:", r2.splitlines()[0])
assert "401" in r2.splitlines()[0]
s_ok.close()
PY

# Leak check on running process & log
if tr '\0' '\n' < /proc/$PID_T/cmdline | grep -q 'synth_int_'; then echo CMDLINE_LEAK; else echo CMDLINE_CLEAN; fi
if tr '\0' '\n' < /proc/$PID_T/environ | grep -q 'synth_int_'; then echo ENVIRON_LEAK; else echo ENVIRON_CLEAN; fi
if grep -q 'synth_int_' /tmp/sec_int/trusted.log; then echo LOG_LEAK; else echo LOG_CLEAN; fi
grep 'Account 1 registration status: 200 (OK)' /tmp/sec_int/trusted.log

kill -9 $PID_T 2>/dev/null || true

# 5. Explicit LOCAL_AUTH_DISABLE=1 check
LOCAL_AUTH_DISABLE=1 TLS_CA_FILE=/tmp/sec_int/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15062 \
LOCAL_ALLOW_IP=127.0.0.1 UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' \
SIP_PASSWORD_FILE=/tmp/sec_int/ims.secret LOG_LEVEL=3 "$BIN" >/tmp/sec_int/dis.log 2>&1 &
PID_D=$!
sleep 2
python3 - << 'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
s.bind(('127.0.0.1', 0))
p = s.getsockname()[1]
s.sendto(f"REGISTER sip:127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{p};branch=z9hG4bKd1;rport\r\nMax-Forwards: 70\r\nFrom: <sip:u@127.0.0.1>;tag=d1\r\nTo: <sip:u@127.0.0.1>\r\nCall-ID: d1@127.0.0.1\r\nCSeq: 1 REGISTER\r\nContact: <sip:u@127.0.0.1:{p}>\r\nExpires: 120\r\nContent-Length: 0\r\n\r\n".encode(), ('127.0.0.1', 15062))
d, _ = s.recvfrom(4096)
print("EXPLICIT_DISABLE:", d.decode().splitlines()[0])
assert "200 OK" in d.decode().splitlines()[0]
s.close()
PY
kill -9 $PID_D 2>/dev/null || true
wait $SRV_PID 2>/dev/null || true
echo "SECURITY_INTEGRATION_SUITE_PASSED"
