#!/usr/bin/env bash
set -euo pipefail

WORK=/work
SRC=$WORK/sources
JOBS=$(nproc)

build_arch() {
  local ARCH="$1"        # amd64 or arm64
  local HOST_TRIPLE="$2" # x86_64-linux-gnu or aarch64-linux-gnu
  local PJ_TARGET="$3"   # x86_64-unknown-linux-gnu or aarch64-unknown-linux-gnu
  local BROOT="/tmp/build-$ARCH"
  local SYSROOT="$BROOT/sysroot"
  local AMR_BUILD="$BROOT/opencore-amr"
  local PJ_BUILD="$BROOT/pjproject"
  local OUT="$WORK/artifacts/linux-$ARCH"

  if [ -f "$OUT/bin/jio_phase6_b2bua" ] && [ -f "$OUT/bin/jio_b2bua_orig" ]; then
    echo "Skipping $ARCH (already built)"
    return 0
  fi

  echo "=========================================="
  echo "Building OpenCORE-AMR + JFC-pjproject + B2BUA for $ARCH ($HOST_TRIPLE)"
  if [ -f "$OUT/bin/jio_phase6_b2bua" ] && [ -f "$OUT/bin/jio_b2bua_orig" ]; then
    echo "Skipping $ARCH (already built)"
    return 0
  fi

  echo "=========================================="
  rm -rf "$BROOT"
  mkdir -p "$SYSROOT" "$OUT/bin" "$OUT/lib" "$OUT/include"

  # 1. Build BelledonneCommunications/opencore-amr
  cp -a "$SRC/opencore-amr" "$AMR_BUILD"
  cd "$AMR_BUILD"
  autoreconf -fi
  if [ "$ARCH" = "arm64" ]; then
    ./configure --host="$HOST_TRIPLE" --prefix="$SYSROOT" --disable-shared --enable-static
  else
    ./configure --prefix="$SYSROOT" --disable-shared --enable-static
  fi
  make -j"$JOBS"
  make install

  # 2. Build JFC-Group/JFC-pjproject (jfc-rustone-2.17) with jiofiber patches
  cp -a "$SRC/JFC-pjproject" "$PJ_BUILD"
  cd "$PJ_BUILD"
  patch -p1 < "$SRC/jiofiber-bridge/patches/pjproject-jiofiber.patch"
  cp "$SRC/jiofiber-bridge/patches/config_site.h" "$PJ_BUILD/pjlib/include/pj/config_site.h"

  python3 - <<'PY'
p = "pjmedia/src/pjmedia-codec/opencore_amr.c"
s = open(p).read()
s = s.replace("PJ_FALSE,       /* octet align      */\n    5900", "PJ_TRUE,        /* octet align      */\n    12200")
s = s.replace("PJ_FALSE,       /* octet align      */\n    12650", "PJ_TRUE,        /* octet align      */\n    12650")
s = s.replace("attr->setting.vad = 1;", "attr->setting.vad = 0;")
open(p, "w").write(s)
PY

  local CC_BIN="gcc"
  local CXX_BIN="g++"
  local AR_BIN="ar"
  local RANLIB_BIN="ranlib"
  if [ "$ARCH" = "arm64" ]; then
    CC_BIN="${HOST_TRIPLE}-gcc"
    CXX_BIN="${HOST_TRIPLE}-g++"
    AR_BIN="${HOST_TRIPLE}-ar"
    RANLIB_BIN="${HOST_TRIPLE}-ranlib"
  fi

  export CC="$CC_BIN" CXX="$CXX_BIN" AR="$AR_BIN" RANLIB="$RANLIB_BIN"
  export CFLAGS="-I$SYSROOT/include -I/usr/include/$HOST_TRIPLE -O2"
  export CXXFLAGS="$CFLAGS"
  export LDFLAGS="-L$SYSROOT/lib -L/usr/lib/$HOST_TRIPLE"

  if [ "$ARCH" = "arm64" ]; then
    PKG_CONFIG_PATH="/usr/lib/aarch64-linux-gnu/pkgconfig:$SYSROOT/lib/pkgconfig" \
    LIBS="-lssl -lcrypto -lstdc++ -lm" \
    ./configure --host="$HOST_TRIPLE" --prefix="$SYSROOT" --disable-shared --disable-sound --disable-video \
      --with-ssl="/usr" --with-opencore-amr="$SYSROOT" --with-opencore-amrwbenc="/usr"
  else
    ./configure --prefix="$SYSROOT" --disable-shared --disable-sound --disable-video \
      --with-opencore-amr="$SYSROOT" --with-opencore-amrwbenc="/usr"
  fi
  make dep -j"$JOBS"
  make -j"$JOBS"
  make install

  # 3. Compile jio_phase6_b2bua and original jio_b2bua.c using pkg-config
  local PJ_CFLAGS PJ_LIBS
  PJ_CFLAGS=$(PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig" pkg-config --cflags libpjproject)
  PJ_LIBS=$(PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig" pkg-config --libs --static libpjproject)

  $CC_BIN -O2 -Wall -Wextra $PJ_CFLAGS \
    "$WORK/src/jio_phase6_b2bua.c" \
    -L"$SYSROOT/lib" -L/usr/lib/"$HOST_TRIPLE" $PJ_LIBS \
    -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -lssl -lcrypto -lpthread -lm -lrt \
    -o "$OUT/bin/jio_phase6_b2bua"

  $CC_BIN -O2 $PJ_CFLAGS \
    "$SRC/jiofiber-bridge/b2bua/jio_b2bua.c" \
    -L"$SYSROOT/lib" -L/usr/lib/"$HOST_TRIPLE" $PJ_LIBS \
    -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -lssl -lcrypto -lpthread -lm -lrt \
    -o "$OUT/bin/jio_b2bua_orig"

  if [ "$ARCH" = "amd64" ]; then
    $CC_BIN -O2 -I"$SYSROOT/include" -I/usr/include/"$HOST_TRIPLE" \
      "$WORK/tests/test_codecs.c" \
      -L"$SYSROOT/lib" -L/usr/lib/"$HOST_TRIPLE" \
      -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -lm \
      -o "$OUT/bin/test_codecs"
  fi

  # Save sysroot libs/headers for automated codec tests on amd64
  cp -a "$SYSROOT/lib"/* "$OUT/lib/"
  cp -a "$SYSROOT/include"/* "$OUT/include/"
  file "$OUT/bin/jio_phase6_b2bua" "$OUT/bin/jio_b2bua_orig"
}

build_arch amd64 x86_64-linux-gnu x86_64-unknown-linux-gnu
build_arch arm64 aarch64-linux-gnu aarch64-unknown-linux-gnu
echo "ALL_LINUX_BUILDS_OK"
