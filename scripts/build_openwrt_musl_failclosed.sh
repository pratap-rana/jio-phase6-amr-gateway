#!/usr/bin/env sh
set -eu

WORK=/work
SRC=$WORK/sources
JOBS=$(nproc)
BROOT=/tmp/build-musl-arm64-fc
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

PJ_CFLAGS=$(PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig" pkg-config --cflags libpjproject)
PJ_LIBS=$(PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig" pkg-config --libs --static libpjproject)

gcc -static -mcpu=cortex-a53 -O2 -Wall -Wextra $PJ_CFLAGS \
  "$WORK/src/jio_phase6_b2bua.c" \
  -L"$SYSROOT/lib" $PJ_LIBS \
  -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -lssl -lcrypto -lz -lstdc++ -lpthread -lm \
  -o "$OUT/bin/jio_phase6_b2bua_musl_failclosed"

strip "$OUT/bin/jio_phase6_b2bua_musl_failclosed" -o "$OUT/bin/jio_phase6_b2bua_musl_failclosed.stripped"
sha256sum "$OUT/bin/jio_phase6_b2bua_musl_failclosed" "$OUT/bin/jio_phase6_b2bua_musl_failclosed.stripped"
ls -lh "$OUT/bin/jio_phase6_b2bua_musl_failclosed"*
echo "OPENWRT_MUSL_FAILCLOSED_BUILD_OK"
