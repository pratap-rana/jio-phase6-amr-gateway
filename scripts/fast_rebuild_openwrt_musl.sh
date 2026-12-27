#!/usr/bin/env sh
set -eu
OUT=/work/artifacts/openwrt-arm64-musl
gcc -static -mcpu=cortex-a53 -O2 -Wall -Wextra \
  -I"$OUT/include" -DPJ_AUTOCONF=1 -DPJ_IS_BIG_ENDIAN=0 -DPJ_IS_LITTLE_ENDIAN=1 \
  /work/src/jio_phase6_b2bua.c \
  -L"$OUT/lib" \
  -lpjsua-aarch64-unknown-linux-musl -lpjsip-ua-aarch64-unknown-linux-musl \
  -lpjsip-simple-aarch64-unknown-linux-musl -lpjsip-aarch64-unknown-linux-musl \
  -lpjmedia-codec-aarch64-unknown-linux-musl -lpjmedia-videodev-aarch64-unknown-linux-musl \
  -lpjmedia-audiodev-aarch64-unknown-linux-musl -lpjmedia-aarch64-unknown-linux-musl \
  -lpjnath-aarch64-unknown-linux-musl -lpjlib-util-aarch64-unknown-linux-musl \
  -lpj-aarch64-unknown-linux-musl -lsrtp-aarch64-unknown-linux-musl \
  -lresample-aarch64-unknown-linux-musl -lgsmcodec-aarch64-unknown-linux-musl \
  -lspeex-aarch64-unknown-linux-musl -lilbccodec-aarch64-unknown-linux-musl \
  -lg7221codec-aarch64-unknown-linux-musl -lwebrtc-aarch64-unknown-linux-musl \
  -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -lssl -lcrypto -lz -lstdc++ -lpthread -lm \
  -o "$OUT/bin/jio_phase6_b2bua_musl_tls_ca"

cp "$OUT/bin/jio_phase6_b2bua_musl_tls_ca" "$OUT/bin/jio_phase6_b2bua_musl_tls_ca.stripped"
strip "$OUT/bin/jio_phase6_b2bua_musl_tls_ca.stripped"
ls -lh "$OUT/bin/jio_phase6_b2bua_musl_tls_ca.stripped"
