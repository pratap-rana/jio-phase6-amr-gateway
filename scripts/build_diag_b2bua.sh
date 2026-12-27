#!/usr/bin/env sh
set -eu

WORK=/work
SRC=$WORK/sources
JOBS=$(nproc)
BROOT=/tmp/build-musl-arm64-diag
SYSROOT=$BROOT/sysroot
OUT=$WORK/artifacts/openwrt-arm64-musl

rm -rf "$BROOT"
mkdir -p "$SYSROOT" "$OUT/bin"

export CFLAGS="-mcpu=cortex-a53 -O2 -I$SYSROOT/include"
export CXXFLAGS="$CFLAGS"
export LDFLAGS="-L$SYSROOT/lib"

cp -a "$SRC/opencore-amr" "$BROOT/opencore-amr"
cd "$BROOT/opencore-amr"
autoreconf -fi >/dev/null 2>&1
./configure --prefix="$SYSROOT" --disable-shared --enable-static >/dev/null
make -j"$JOBS" >/dev/null
make install >/dev/null

cp -a "$SRC/vo-amrwbenc" "$BROOT/vo-amrwbenc"
cd "$BROOT/vo-amrwbenc"
autoreconf -fi >/dev/null 2>&1
./configure --prefix="$SYSROOT" --disable-shared --enable-static >/dev/null
make -j"$JOBS" >/dev/null
make install >/dev/null

cp -a "$SRC/JFC-pjproject" "$BROOT/pjproject"
cd "$BROOT/pjproject"
patch -p1 < "$SRC/jiofiber-bridge/patches/pjproject-jiofiber.patch" >/dev/null
cp "$SRC/jiofiber-bridge/patches/config_site.h" "$BROOT/pjproject/pjlib/include/pj/config_site.h"

python3 - <<'PY'
p = "pjmedia/src/pjmedia-codec/opencore_amr.c"
s = open(p).read()
s = s.replace("PJ_FALSE,       /* octet align      */\n    5900", "PJ_TRUE,        /* octet align      */\n    12200")
s = s.replace("PJ_FALSE,       /* octet align      */\n    12650", "PJ_TRUE,        /* octet align      */\n    12650")
s = s.replace("attr->setting.vad = 1;", "attr->setting.vad = 0;")
open(p, "w").write(s)
PY

LIBS="-lssl -lcrypto -lz -lstdc++ -lm" \
./configure --prefix="$SYSROOT" --disable-shared --disable-sound --disable-video \
  --with-ssl="/usr" --with-opencore-amr="$SYSROOT" --with-opencore-amrwbenc="$SYSROOT" >/dev/null
make dep -j"$JOBS" >/dev/null 2>&1
make -j"$JOBS" >/dev/null
make install >/dev/null

cp "$WORK/src/jio_phase6_b2bua.c" "$BROOT/jio_diag.c"
python3 - <<'PY'
p = "/tmp/build-musl-arm64-diag/jio_diag.c"
s = open(p).read()
target = "    const pjsip_digest_credential *dig = &auth->credential.digest;"
inject = target + """
    static int diag_logged = 0;
    if (!diag_logged) {
        diag_logged = 1;
        int u_match = (dig->username.slen == (pj_ssize_t)strlen(g_local_auth_user) &&
                       memcmp(dig->username.ptr, g_local_auth_user, (size_t)dig->username.slen) == 0);
        int r_match = (dig->realm.slen == (pj_ssize_t)strlen(g_local_realm) &&
                       memcmp(dig->realm.ptr, g_local_realm, (size_t)dig->realm.slen) == 0);
        PJ_LOG(2, (THIS_FILE,
            "DIAG_DIGEST_META user='%.*s' realm='%.*s' alg='%.*s' qop='%.*s' nc_present=%s cnonce_present=%s resp_len=%d user_cmp=%s realm_cmp=%s",
            (int)dig->username.slen, dig->username.ptr ? dig->username.ptr : "",
            (int)dig->realm.slen, dig->realm.ptr ? dig->realm.ptr : "",
            (int)dig->algorithm.slen, dig->algorithm.ptr ? dig->algorithm.ptr : "",
            (int)dig->qop.slen, dig->qop.ptr ? dig->qop.ptr : "",
            (dig->nc.slen > 0) ? "TRUE" : "FALSE",
            (dig->cnonce.slen > 0) ? "TRUE" : "FALSE",
            (int)dig->response.slen,
            u_match ? "MATCH" : "MISMATCH",
            r_match ? "MATCH" : "MISMATCH"));
    }"""
assert target in s
open(p, "w").write(s.replace(target, inject, 1))
PY

PJ_CFLAGS=$(PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig" pkg-config --cflags libpjproject)
PJ_LIBS=$(PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig" pkg-config --libs --static libpjproject)

gcc -static -mcpu=cortex-a53 -O2 -Wall -Wextra $PJ_CFLAGS \
  "$BROOT/jio_diag.c" \
  -L"$SYSROOT/lib" $PJ_LIBS \
  -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -lssl -lcrypto -lz -lstdc++ -lpthread -lm \
  -o "$OUT/bin/jio_phase6_b2bua_diag"

strip "$OUT/bin/jio_phase6_b2bua_diag" -o "$OUT/bin/jio_phase6_b2bua_diag.stripped"
sha256sum "$OUT/bin/jio_phase6_b2bua_diag.stripped"
echo "DIAG_BUILD_OK"
