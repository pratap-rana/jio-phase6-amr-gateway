#!/usr/bin/env sh
set -eu

BIN=/work/artifacts/openwrt-arm64-musl/bin/jio_phase6_b2bua_musl_failclosed.stripped
mkdir -p /tmp/fc_test
chmod 755 /tmp/fc_test

cat > /tmp/fc_test/ext.cnf << 'EOF'
subjectAltName = IP:127.0.0.1,DNS:mock-ims.local
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF
openssl genrsa -out /tmp/fc_test/ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key /tmp/fc_test/ca.key -sha256 -days 1 -subj '/CN=Mock-CA' -out /tmp/fc_test/ca.crt 2>/dev/null
chmod 644 /tmp/fc_test/ca.crt

printf 'synth_fc_pass_01\n' > /tmp/fc_test/valid.secret
chmod 644 /tmp/fc_test/valid.secret
: > /tmp/fc_test/empty.secret
chmod 644 /tmp/fc_test/empty.secret
printf 'synth_fc_pass_01\n' > /tmp/fc_test/unreadable.secret
chmod 600 /tmp/fc_test/unreadable.secret
python3 -c "print('A' * 130)" > /tmp/fc_test/oversize.secret
chmod 644 /tmp/fc_test/oversize.secret
printf 'synth_ims_01\n' > /tmp/fc_test/ims.secret
chmod 644 /tmp/fc_test/ims.secret

run_expect_fail() {
    name="$1"
    shift
    set +e
    out=$(env "$@" "$BIN" 2>&1)
    rc=$?
    set -e
    echo "=== $name (exit=$rc) ==="
    echo "$out" | head -n 5
    if [ "$rc" -eq 0 ]; then
        echo "FAIL: expected non-zero exit for $name"
        exit 1
    fi
}

# 2. Missing secret file
run_expect_fail "TEST2_MISSING_SECRET" \
  TLS_VERIFY=1 TLS_CA_FILE=/tmp/fc_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 \
  LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_user LOCAL_AUTH_PASS_FILE=/tmp/fc_test/does_not_exist.secret \
  SIP_PASSWORD_FILE=/tmp/fc_test/ims.secret

# 3. Empty secret file
run_expect_fail "TEST3_EMPTY_SECRET" \
  TLS_VERIFY=1 TLS_CA_FILE=/tmp/fc_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 \
  LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_user LOCAL_AUTH_PASS_FILE=/tmp/fc_test/empty.secret \
  SIP_PASSWORD_FILE=/tmp/fc_test/ims.secret

# 4. Unreadable secret file (as nobody user against chmod 600 root-owned file)
set +e
out_unr=$(su -s /bin/sh nobody -c "TLS_VERIFY=1 TLS_CA_FILE=/tmp/fc_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_user LOCAL_AUTH_PASS_FILE=/tmp/fc_test/unreadable.secret SIP_PASSWORD_FILE=/tmp/fc_test/ims.secret $BIN" 2>&1)
rc_unr=$?
set -e
echo "=== TEST4_UNREADABLE_SECRET (exit=$rc_unr) ==="
echo "$out_unr" | head -n 5
if [ "$rc_unr" -eq 0 ]; then echo "FAIL: expected non-zero exit for TEST4"; exit 1; fi

# 5. Username configured without password
run_expect_fail "TEST5_USER_NO_PASS" \
  TLS_VERIFY=1 TLS_CA_FILE=/tmp/fc_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 \
  LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_user \
  SIP_PASSWORD_FILE=/tmp/fc_test/ims.secret

# 7. Oversized secret file (>127 bytes)
run_expect_fail "TEST7_OVERSIZE_SECRET" \
  TLS_VERIFY=1 TLS_CA_FILE=/tmp/fc_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 \
  LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_user LOCAL_AUTH_PASS_FILE=/tmp/fc_test/oversize.secret \
  SIP_PASSWORD_FILE=/tmp/fc_test/ims.secret

# 1. Valid secret file -> startup succeeds + 401 -> 200 OK
TLS_VERIFY=1 TLS_CA_FILE=/tmp/fc_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15061 \
LOCAL_ALLOW_IP=127.0.0.1 LOCAL_AUTH_USER=synth_user LOCAL_AUTH_PASS_FILE=/tmp/fc_test/valid.secret \
UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' SIP_PASSWORD_FILE=/tmp/fc_test/ims.secret \
LOG_LEVEL=3 "$BIN" >/tmp/fc_test/valid.log 2>&1 &
BPID=$!
sleep 2

python3 - << 'PY'
import socket, hashlib, re
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(3.0)
sock.bind(('127.0.0.1', 0))
lport = sock.getsockname()[1]
r1 = f"REGISTER sip:127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{lport};branch=z9hG4bKfc1;rport\r\nMax-Forwards: 70\r\nFrom: <sip:synth_user@127.0.0.1>;tag=fc1\r\nTo: <sip:synth_user@127.0.0.1>\r\nCall-ID: fc1@127.0.0.1\r\nCSeq: 1 REGISTER\r\nContact: <sip:synth_user@127.0.0.1:{lport}>\r\nExpires: 120\r\nContent-Length: 0\r\n\r\n"
sock.sendto(r1.encode(), ('127.0.0.1', 15061))
d1, _ = sock.recvfrom(4096)
s1 = d1.decode()
print("TEST1_UNAUTH:", s1.splitlines()[0])
assert "401" in s1.splitlines()[0]
realm = re.search(r'realm="([^"]+)"', s1).group(1)
nonce = re.search(r'nonce="([^"]+)"', s1).group(1)
ha1 = hashlib.md5(f"synth_user:{realm}:synth_fc_pass_01".encode()).hexdigest()
ha2 = hashlib.md5(b"REGISTER:sip:127.0.0.1").hexdigest()
resp = hashlib.md5(f"{ha1}:{nonce}:00000001:cn1:auth:{ha2}".encode()).hexdigest()
r2 = f"REGISTER sip:127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{lport};branch=z9hG4bKfc2;rport\r\nMax-Forwards: 70\r\nFrom: <sip:synth_user@127.0.0.1>;tag=fc1\r\nTo: <sip:synth_user@127.0.0.1>\r\nCall-ID: fc1@127.0.0.1\r\nCSeq: 2 REGISTER\r\nContact: <sip:synth_user@127.0.0.1:{lport}>\r\nAuthorization: Digest username=\"synth_user\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"sip:127.0.0.1\", response=\"{resp}\", qop=auth, nc=00000001, cnonce=\"cn1\", algorithm=MD5\r\nExpires: 120\r\nContent-Length: 0\r\n\r\n"
sock.sendto(r2.encode(), ('127.0.0.1', 15061))
d2, _ = sock.recvfrom(4096)
print("TEST1_AUTH:", d2.decode().splitlines()[0])
assert "200 OK" in d2.decode().splitlines()[0]
sock.close()
PY

kill -9 $BPID 2>/dev/null || true
sleep 1

# 6. Explicitly disabled authentication (LOCAL_AUTH_DISABLE=1)
LOCAL_AUTH_DISABLE=1 TLS_VERIFY=1 TLS_CA_FILE=/tmp/fc_test/ca.crt BIND_IP=127.0.0.1 LOCAL_PORT=15062 \
LOCAL_ALLOW_IP=127.0.0.1 UP_PROXY='sip:127.0.0.1:15068;transport=tls;lr' \
SIP_PASSWORD_FILE=/tmp/fc_test/ims.secret LOG_LEVEL=3 "$BIN" >/tmp/fc_test/disabled.log 2>&1 &
BPID2=$!
sleep 2

python3 - << 'PY'
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(3.0)
sock.bind(('127.0.0.1', 0))
lport = sock.getsockname()[1]
r1 = f"REGISTER sip:127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{lport};branch=z9hG4bKfc3;rport\r\nMax-Forwards: 70\r\nFrom: <sip:synth_user@127.0.0.1>;tag=fc3\r\nTo: <sip:synth_user@127.0.0.1>\r\nCall-ID: fc3@127.0.0.1\r\nCSeq: 1 REGISTER\r\nContact: <sip:synth_user@127.0.0.1:{lport}>\r\nExpires: 120\r\nContent-Length: 0\r\n\r\n"
sock.sendto(r1.encode(), ('127.0.0.1', 15062))
d1, _ = sock.recvfrom(4096)
print("TEST6_EXPLICIT_DISABLE:", d1.decode().splitlines()[0])
assert "200 OK" in d1.decode().splitlines()[0]
sock.close()
PY

kill -9 $BPID2 2>/dev/null || true
echo "ALL_FAIL_CLOSED_TESTS_PASSED"
