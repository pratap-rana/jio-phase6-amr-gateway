# ARM64 Dependency Report (`jio_phase6_b2bua`)

**Verified Inside:** `jio-phase7-arm64-runtime:latest` (`arm64v8/debian:bookworm-slim`, `uname -m = aarch64`)

---

## 1. Binary Architecture (`file`)
`/work/artifacts/linux-arm64/bin/jio_phase6_b2bua: ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=0e5b0ab63e1e013b36d9e0463cf374522ae56357, for GNU/Linux 3.7.0, with debug_info, not stripped`

## 2. Runtime Dynamic Linker Resolution (`ldd` & `readelf -d`)
All shared library dependencies resolved cleanly inside `arm64v8/debian:bookworm-slim`:

| Shared Library (`NEEDED`) | Resolved Path (`ldd`) | Package Needed on Target Pi |
|---|---|---|
| `libssl.so.3` | `/lib/aarch64-linux-gnu/libssl.so.3` | `libssl3` |
| `libcrypto.so.3` | `/lib/aarch64-linux-gnu/libcrypto.so.3` | `libssl3` |
| `libvo-amrwbenc.so.0` | `/lib/aarch64-linux-gnu/libvo-amrwbenc.so.0` | `libvo-amrwbenc0` |
| `libm.so.6` | `/lib/aarch64-linux-gnu/libm.so.6` | `libc6` |
| `libc.so.6` | `/lib/aarch64-linux-gnu/libc.so.6` | `libc6` |
| `ld-linux-aarch64.so.1` | `/lib/ld-linux-aarch64.so.1` | `libc6` |

- **Statically Linked Libraries:** `libopencore-amrnb.a`, `libopencore-amrwb.a`, and `JFC-pjproject` (`jfc-rustone-2.17`).
- **Status:** **PASS** (zero missing libraries).
