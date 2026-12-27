# Linux ARM64 Cross-Compilation & Dependency Report

**Target:** Raspberry Pi 4 / 5 (64-bit Linux `aarch64`)  
**Build Script:** `scripts/build_all_linux.sh` inside `jio-phase6-builder:latest` (`gcc-aarch64-linux-gnu` / `g++-aarch64-linux-gnu`)

---

## 1. Build Artifacts Verified
- `artifacts/linux-arm64/bin/jio_phase6_b2bua`:
  - `file` output: `ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=0e5b0ab63e1e013b36d9e0463cf374522ae56357, for GNU/Linux 3.7.0, with debug_info, not stripped`
- `artifacts/linux-arm64/bin/jio_b2bua_orig`:
  - `file` output: `ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=3b41d38f14b09504424b274a9f54091b289422ed`

## 2. Native Library & Symbol Verification (`aarch64-linux-gnu-readelf` / `nm`)
- **Initial Cross-Compile Catch & Fix:** The first ARM64 configure pass omitted OpenSSL because `PKG_CONFIG_PATH` lacked `/usr/lib/aarch64-linux-gnu/pkgconfig`. After adding `PKG_CONFIG_PATH="/usr/lib/aarch64-linux-gnu/pkgconfig:$SYSROOT/lib/pkgconfig"` and `--with-ssl="/usr"`, the final binary links:
  - `libssl.so.3`
  - `libcrypto.so.3`
  - `libvo-amrwbenc.so.0`
  - `libm.so.6`
  - `libc.so.6`
  - *(Static libraries compiled & linked in: `libopencore-amrnb.a`, `libopencore-amrwb.a`, `JFC-pjproject` `2.17`)*
- **Verified TLS Symbols:** `pjsip_tls_transport_start`, `pjsip_tls_transport_start2`, `pjsip_tls_transport_restart` present in `jio_phase6_b2bua`.

## 3. Classification
- **Linux ARM64 Cross-Compilation:** **PASS**
- **ARM64 Binary & Library Dependencies:** **PASS**
- **ARM64 Runtime Smoke Test:** **NOT TESTED** (`qemu-aarch64` / `qemu-aarch64-static` not installed in the x86_64 Docker host; requires execution on target Raspberry Pi 4/5 hardware).
