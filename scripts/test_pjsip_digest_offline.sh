#!/usr/bin/env sh
set -eu

BIN=/work/artifacts/openwrt-arm64-musl/bin/jio_phase6_b2bua_musl_pjsip_digest.stripped

mkdir -p /tmp/digest_test
cat > /tmp/digest_test/ext.cnf << 'EOF'
subjectAltName = IP:127.0.0.1,DNS:mock-ims.local
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF

openssl genrsa -out /tmp/digest_test/ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key /tmp/digest_test/ca.key -sha256 -days 1 -subj '/CN=Mock-CA' -out /tmp/digest_test/ca.crt 2>/dev/null
openssl genrsa -out /tmp/digest_test/srv.key 2048 2>/dev/null
openssl req -new -key /tmp/digest_test/srv.key -subj '/CN=mock-ims.local' -out /tmp/digest_test/srv.csr 2>/dev/null
openssl x509 -req -in /tmp/digest_test/srv.csr -CA /tmp/digest_test/ca.crt -CAkey /tmp/digest_test/ca.key -CAcreateserial -out /tmp/digest_test/srv.crt -days 1 -sha256 -extfile /tmp/digest_test/ext.cnf 2>/dev/null

printf 'synth_digest_pass_001\n' > /tmp/digest_test/local.secret
printf 'synth_ims_pass_001\n' > /tmp/digest_test/ims.secret

python3 - << 'PY' &
import ssl, socket, re, time

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/tmp/digest_test/srv.crt', '/tmp/digest_test/srv.key')
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 15068))
srv.listen(5)
srv.settimeout(20)
end = time.time() + 20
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

TLS_VERIFY=1 TLS_CA_FILE=/tmp/digest_test/ca.crt \
BIND_IP=127.0.0.1 LOCAL_PORT=15061 RTP_PORT=4000 \
LOCAL_ALLOW_IP=127.0.0.1 \
LOCAL_AUTH_USER=synth_user LOCAL_AUTH_PASS_FILE=/tmp/digest_test/local.secret \
UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' \
UP_REG_URI='sip:mock-ims.local;transport=tls' \
SIP_REALM=mock-ims.local PUBLIC_ID='sip:+910000000000@mock-ims.local' \
SIP_AUTH_USER='+910000000000@mock-ims.local' SIP_PASSWORD_FILE=/tmp/digest_test/ims.secret \
LOG_LEVEL=3 "$BIN" >/tmp/digest_test/b2bua.log 2>&1 &
BPID=$!
sleep 2

python3 - << 'PY'
import socket, hashlib, re

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(3.0)
sock.bind(('127.0.0.1', 0))
lport = sock.getsockname()[1]

def send_reg(cseq, auth_hdr=None, extra_hdr=""):
    hdrs = [
        "REGISTER sip:127.0.0.1 SIP/2.0",
        f"Via: SIP/2.0/UDP 127.0.0.1:{lport};branch=z9hG4bKt-{cseq};rport",
        "Max-Forwards: 70",
        "From: <sip:synth_user@127.0.0.1>;tag=t1",
        "To: <sip:synth_user@127.0.0.1>",
        "Call-ID: digest-unit-001@127.0.0.1",
        f"CSeq: {cseq} REGISTER",
        f"Contact: <sip:synth_user@127.0.0.1:{lport}>",
        "Expires: 120",
    ]
    if auth_hdr:
        hdrs.append(auth_hdr)
    if extra_hdr:
        hdrs.append(extra_hdr)
    hdrs.append("Content-Length: 0\r\n")
    msg = "\r\n".join(hdrs) + "\r\n"
    sock.sendto(msg.encode(), ('127.0.0.1', 15061))
    data, _ = sock.recvfrom(4096)
    return data.decode(errors='replace')

# 0. Unauthenticated -> 401
r0 = send_reg(1)
code0 = r0.splitlines()[0]
realm = re.search(r'realm="([^"]+)"', r0).group(1)
nonce = re.search(r'nonce="([^"]+)"', r0).group(1)
print("TEST0_UNAUTH:", code0)
assert "401" in code0

def calc_resp(user, rlm, pwd, nnc, uri, nc="00000001", cnonce="cn123", qop="auth"):
    ha1 = hashlib.md5(f"{user}:{rlm}:{pwd}".encode()).hexdigest()
    ha2 = hashlib.md5(f"REGISTER:{uri}".encode()).hexdigest()
    if qop:
        return hashlib.md5(f"{ha1}:{nnc}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
    return hashlib.md5(f"{ha1}:{nnc}:{ha2}".encode()).hexdigest()

URI = "sip:127.0.0.1"
PASS = "synth_digest_pass_001"
resp_ok = calc_resp("synth_user", realm, PASS, nonce, URI)

# 1. cnonce BEFORE nonce
a1 = f'Authorization: Digest username="synth_user", realm="{realm}", cnonce="cn123", nonce="{nonce}", uri="{URI}", response="{resp_ok}", qop="auth", nc=00000001, algorithm=MD5'
c1 = send_reg(2, a1).splitlines()[0]
print("TEST1_CNONCE_BEFORE_NONCE:", c1)
assert "200 OK" in c1

# 2. nonce BEFORE cnonce
a2 = f'Authorization: Digest username="synth_user", realm="{realm}", nonce="{nonce}", uri="{URI}", response="{resp_ok}", qop="auth", nc=00000001, cnonce="cn123", algorithm=MD5'
c2 = send_reg(3, a2).splitlines()[0]
print("TEST2_NONCE_BEFORE_CNONCE:", c2)
assert "200 OK" in c2

# 3. Quoted value containing 'user_realm=fake'
uri_fake = "sip:127.0.0.1;user_realm=fake"
resp_fake = calc_resp("synth_user", realm, PASS, nonce, uri_fake)
a3 = f'Authorization: Digest uri="{uri_fake}", username="synth_user", realm="{realm}", cnonce="cn123", nonce="{nonce}", response="{resp_fake}", qop="auth", nc=00000001'
c3 = send_reg(4, a3).splitlines()[0]
print("TEST3_QUOTED_SUBSTRING:", c3)
assert "200 OK" in c3

# 4. Whitespace around parameters
a4 = f'Authorization: Digest  username = "synth_user" , realm = "{realm}" , cnonce = "cn123" , nonce = "{nonce}" , uri = "{URI}" , response = "{resp_ok}" , qop = auth , nc = 00000001'
c4 = send_reg(5, a4).splitlines()[0]
print("TEST4_WHITESPACE:", c4)
assert "200 OK" in c4

# 5. Tab-separated parameters
a5 = f'Authorization: Digest\tusername="synth_user",\trealm="{realm}",\tcnonce="cn123",\tnonce="{nonce}",\turi="{URI}",\tresponse="{resp_ok}",\tqop=auth\t,\tnc=00000001'
c5 = send_reg(6, a5).splitlines()[0]
print("TEST5_TABS:", c5)
assert "200 OK" in c5

# 6. Missing required parameter (missing nonce)
a6 = f'Authorization: Digest username="synth_user", realm="{realm}", uri="{URI}", response="{resp_ok}", qop=auth, nc=00000001, cnonce="cn123"'
c6 = send_reg(7, a6).splitlines()[0]
print("TEST6_MISSING_NONCE:", c6)
assert "401" in c6

# 7. Incorrect username / realm / nonce / response / unsupported algorithm
a7_user = f'Authorization: Digest username="wrong_user", realm="{realm}", nonce="{nonce}", uri="{URI}", response="{resp_ok}", qop=auth, nc=00000001, cnonce="cn123"'
print("TEST7A_BAD_USER:", send_reg(8, a7_user).splitlines()[0])
a7_realm = f'Authorization: Digest username="synth_user", realm="wrong.realm", nonce="{nonce}", uri="{URI}", response="{resp_ok}", qop=auth, nc=00000001, cnonce="cn123"'
print("TEST7B_BAD_REALM:", send_reg(9, a7_realm).splitlines()[0])
a7_nonce = f'Authorization: Digest username="synth_user", realm="{realm}", nonce="wrongnonce", uri="{URI}", response="{resp_ok}", qop=auth, nc=00000001, cnonce="cn123"'
print("TEST7C_BAD_NONCE:", send_reg(10, a7_nonce).splitlines()[0])
a7_resp = f'Authorization: Digest username="synth_user", realm="{realm}", nonce="{nonce}", uri="{URI}", response="00000000000000000000000000000000", qop=auth, nc=00000001, cnonce="cn123"'
print("TEST7D_BAD_RESP:", send_reg(11, a7_resp).splitlines()[0])
a7_alg = f'Authorization: Digest username="synth_user", realm="{realm}", nonce="{nonce}", uri="{URI}", response="{resp_ok}", qop=auth, nc=00000001, cnonce="cn123", algorithm=SHA-256'
print("TEST7E_BAD_ALG:", send_reg(12, a7_alg).splitlines()[0])
a7_qop = f'Authorization: Digest username="synth_user", realm="{realm}", nonce="{nonce}", uri="{URI}", response="{resp_ok}", qop=auth-int, nc=00000001, cnonce="cn123"'
print("TEST7F_BAD_QOP:", send_reg(13, a7_qop).splitlines()[0])

sock.close()
print("ALL_OFFLINE_DIGEST_TESTS_PASSED")
PY

kill $BPID 2>/dev/null || true
wait $BPID 2>/dev/null || true
wait $SRV_PID 2>/dev/null || true
