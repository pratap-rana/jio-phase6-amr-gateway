#!/usr/bin/env sh
set -eu

BIN=/work/artifacts/openwrt-arm64-musl/bin/jio_phase6_b2bua_musl_tls_ca.stripped

echo "=== 1. FILE & SHA256 ==="
file "$BIN"
sha256sum "$BIN"

echo "=== 2. READELF -h ==="
readelf -h "$BIN" | grep -E "Class:|Data:|Type:|Machine:|Entry point"

echo "=== 3. READELF -l (INTERP / DYNAMIC CHECK) ==="
readelf -l "$BIN" | grep -E "INTERP|DYNAMIC|LOAD" || true

echo "=== 4. LDD CHECK ==="
ldd "$BIN" 2>&1 || true

echo "=== 5. GENERATE MOCK CA + OTHER CA + SERVER CERT ==="
mkdir -p /tmp/tls_ca_test
cat > /tmp/tls_ca_test/ext.cnf << 'EOF'
subjectAltName = IP:127.0.0.1,DNS:mock-ims.local
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF

openssl genrsa -out /tmp/tls_ca_test/ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key /tmp/tls_ca_test/ca.key -sha256 -days 1 -subj '/CN=Mock-Trusted-CA' -out /tmp/tls_ca_test/ca.crt 2>/dev/null
openssl genrsa -out /tmp/tls_ca_test/other_ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key /tmp/tls_ca_test/other_ca.key -sha256 -days 1 -subj '/CN=Mock-Untrusted-CA' -out /tmp/tls_ca_test/other_ca.crt 2>/dev/null
openssl genrsa -out /tmp/tls_ca_test/srv.key 2048 2>/dev/null
openssl req -new -key /tmp/tls_ca_test/srv.key -subj '/CN=mock-ims.local' -out /tmp/tls_ca_test/srv.csr 2>/dev/null
openssl x509 -req -in /tmp/tls_ca_test/srv.csr -CA /tmp/tls_ca_test/ca.crt -CAkey /tmp/tls_ca_test/ca.key -CAcreateserial -out /tmp/tls_ca_test/srv.crt -days 1 -sha256 -extfile /tmp/tls_ca_test/ext.cnf 2>/dev/null

echo "=== 6. TEST A: MISSING CA FILE FAILURE ==="
printf 'test_pass_123\n' > /tmp/tls_ca_test/ims.secret
set +e
TLS_VERIFY=1 TLS_CA_FILE=/tmp/tls_ca_test/does_not_exist.crt SIP_PASSWORD_FILE=/tmp/tls_ca_test/ims.secret "$BIN" >/tmp/tls_ca_test/missing.log 2>&1
RC_MISSING=$?
set -e
echo "MISSING_CA_EXIT_CODE=$RC_MISSING"
cat /tmp/tls_ca_test/missing.log

echo "=== 7. START PYTHON MOCK TLS SIP SERVER (127.0.0.1:15068) ==="
python3 - << 'PY' &
import ssl, socket, re, time

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/tmp/tls_ca_test/srv.crt', '/tmp/tls_ca_test/srv.key')
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 15068))
srv.listen(5)
srv.settimeout(12)
end = time.time() + 12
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
            if not d:
                break
            buf += d
            if b'\r\n\r\n' in buf:
                hdr = buf.decode(errors='replace')
                if 'REGISTER ' in hdr:
                    via = [v.strip() for v in re.findall(r'^Via:.*$', hdr, re.M)]
                    frm = re.search(r'^From:.*$', hdr, re.M).group(0).strip()
                    to = re.search(r'^To:.*$', hdr, re.M).group(0).strip()
                    cid = re.search(r'^Call-ID:.*$', hdr, re.M).group(0).strip()
                    cseq = re.search(r'^CSeq:.*$', hdr, re.M).group(0).strip()
                    resp = ('SIP/2.0 200 OK\r\n' + '\r\n'.join(via) + f'\r\n{frm}\r\n{to};tag=m1\r\n{cid}\r\n{cseq}\r\nExpires: 3600\r\nContent-Length: 0\r\n\r\n')
                    sc.sendall(resp.encode())
                buf = b''
        sc.close()
    except Exception:
        pass
srv.close()
PY
SRV_PID=$!
sleep 1

echo "=== 8. TEST B: TRUSTED CA SUCCESS ==="
TLS_VERIFY=1 TLS_CA_FILE=/tmp/tls_ca_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' UP_REG_URI='sip:mock-ims.local;transport=tls' SIP_REALM=mock-ims.local PUBLIC_ID='sip:+910000000000@mock-ims.local' SIP_AUTH_USER='+910000000000@mock-ims.local' SIP_PASSWORD_FILE=/tmp/tls_ca_test/ims.secret LOG_LEVEL=3 "$BIN" >/tmp/tls_ca_test/trusted.log 2>&1 &
BPID=$!
sleep 2
kill $BPID 2>/dev/null || true
wait $BPID 2>/dev/null || true
cat /tmp/tls_ca_test/trusted.log

echo "=== 9. TEST C: UNTRUSTED CA REJECTION ==="
TLS_VERIFY=1 TLS_CA_FILE=/tmp/tls_ca_test/other_ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15062 UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' UP_REG_URI='sip:mock-ims.local;transport=tls' SIP_REALM=mock-ims.local PUBLIC_ID='sip:+910000000000@mock-ims.local' SIP_AUTH_USER='+910000000000@mock-ims.local' SIP_PASSWORD_FILE=/tmp/tls_ca_test/ims.secret LOG_LEVEL=3 "$BIN" >/tmp/tls_ca_test/untrusted.log 2>&1 &
BPID2=$!
sleep 2
kill $BPID2 2>/dev/null || true
wait $BPID2 2>/dev/null || true
cat /tmp/tls_ca_test/untrusted.log

wait $SRV_PID 2>/dev/null || true
echo "TLS_CA_TESTS_DONE"
