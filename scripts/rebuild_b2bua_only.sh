#!/usr/bin/env bash
set -euo pipefail

WORK=/work

compile_one() {
  local ARCH="$1"
  local CC_BIN="$2"
  local HOST_TRIPLE="$3"
  local ART="$WORK/artifacts/linux-$ARCH"
  local PJ_CFLAGS PJ_LIBS

  echo "Compiling hardened jio_phase6_b2bua for $ARCH..."
  PJ_CFLAGS=$(PKG_CONFIG_PATH="$ART/lib/pkgconfig" pkg-config --cflags libpjproject)
  PJ_LIBS=$(PKG_CONFIG_PATH="$ART/lib/pkgconfig" pkg-config --libs --static libpjproject)
  # Rewrite /tmp/build-$ARCH/sysroot/lib to $ART/lib
  PJ_LIBS=${PJ_LIBS//\/tmp\/build-$ARCH\/sysroot\/lib/$ART\/lib}
  PJ_CFLAGS=${PJ_CFLAGS//\/tmp\/build-$ARCH\/sysroot\/include/$ART\/include}

  $CC_BIN -O2 -Wall -Wextra $PJ_CFLAGS \
    "$WORK/src/jio_phase6_b2bua.c" \
    -L"$ART/lib" -L/usr/lib/"$HOST_TRIPLE" $PJ_LIBS \
    -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -lssl -lcrypto -lstdc++ -lpthread -lm -lrt \
    -o "$ART/bin/jio_phase6_b2bua"
  file "$ART/bin/jio_phase6_b2bua"
}

compile_one amd64 gcc x86_64-linux-gnu
compile_one arm64 aarch64-linux-gnu-gcc aarch64-linux-gnu
echo "REBUILD_OK"
