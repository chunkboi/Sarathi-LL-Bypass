# seb_keys — Native C++26 SEB Emulator & CDP Proxy

![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6)
![Standard](https://img.shields.io/badge/C%2B%2B-26%20(MSVC)-blue)
![Version](https://img.shields.io/badge/Version-2.1.0-green)
![Dependencies](https://img.shields.io/badge/Dependencies-Windows%20OS%20DLLs%20Only-success)
![License](https://img.shields.io/badge/License-MIT-green)

A standalone, zero-dependency Windows x64 C++26 utility that derives Safe Exam Browser (SEB) `ConfigKey` and `BrowserExamKey` values directly from a local SEB installation and `.seb` configuration (`xml`, `plnd`, `gzip`, and empty-password `pwcc`/`pswd`), and optionally launches Chromium/Edge behind a raw WinSock2 Chrome DevTools Protocol (CDP) proxy targeting the **Sarathi Parivahan Learner's License (LL) Test**.

The MSVC Release build compiles into a single static executable (`seb_keys.exe`, under 1 MB) linked solely against built-in Windows system libraries (`advapi32.lib`, `bcrypt.lib`, `crypt32.lib`, `delayimp.lib`, `iphlpapi.lib`, `version.lib`, `wintrust.lib`, `ws2_32.lib`, plus runtime-resolved `ntdll.dll`). No Python, Node.js, Playwright/Patchright, or external runtime DLLs are required.

> **Disclaimer**
> This repository is provided for security research and educational reverse-engineering only. Do not run it against live production endpoints.

---

## Features

- **Native SEB Key Derivation**
  - Unpacks `.seb` containers up to 8 nested layers: raw XML plist, `plnd`, RFC 1952 `gzip`, and empty-password RNCryptor v2/v3 (`pwcc`/`pswd`) using guard-page-isolated, WER-excluded key buffers (`GuardedSecretBuffer`).
  - Extracts the 40-hex-character integrity salt directly from `seb_x64.dll`'s `.text` section via a single-open `FILE_SHARE_READ` handle pinned across `WinVerifyTrust` and `NtMappedFile::open_handle`.
  - Computes canonical `.NET`-compatible `ConfigKey` JSON using Windows `CompareStringEx` invariant ordering and SHA-256.
  - Fingerprints the local SEB installation tree in parallel worker threads (`NtQueryDirectoryFile`, reusable `BCRYPT_HASH_REUSABLE_FLAG` SHA-256 handles, `NtMappedFile` + `PrefetchVirtualMemory` for large files, PE version info via `version.dll`, and Authenticode thumbprints via `crypt32.dll`).

- **Performance**
  - Split cache: `.seb_tree_cache.json` (~950 bytes) holds validated metadata and the DPAPI seal while raw tree bytes live in `.seb_tree_cache.json.blob` (no base64 bloat; skipped completely on full cache hits).
  - Slicing-by-8 CRC-32 with full RFC 1952 `FHCRC`, `CRC-32`, and `ISIZE` checks, `dist == 1` `memset` RLE fast paths, and `MAX_DECOMPRESSION_RATIO = 256` bomb guard in `inflate.hpp`.
  - SWAR 8-byte scanning in `json.hpp`, escape-free / entity-free fast paths in `json.hpp` and `plist.hpp`, and zero-copy `ConfigKey` serialization.
  - Zero-copy `WSASend` scatter-gather WebSocket framing with in-place masking, lightweight `Fetch.requestPaused` fast-scanning, `append_json_id_fast()`, CSP header caching, transparent `std::string_view` `header_cache` lookup, and local `204` short-circuiting for `favicon.ico`.
  - TTY-aware ANSI color output (`ansi.hpp`), honoring `NO_COLOR`, `--no-color`, pipes, and machine-readable output formats.

- **Security & OS Hardening**
  - First-line `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` plus `/DELAYLOAD` for `crypt32.dll`, `wintrust.dll`, and `version.dll`.
  - `SetProcessMitigationPolicy`: strict ACG (`AllowRemoteDowngrade = 0`, `AllowThreadOptOut = 0`), strict handles, image-load restrictions, disabled extension points, enforced `MicrosoftSignedOnly` (`AuditMicrosoftSignedOnly = 0`), strict CFG (+ export suppression/XFG fallback), CET shadow stack strict mode (when active), non-system font blocking, redirection trust, side-channel isolation (`RestrictCoreSharing` fallback), and deferred `DisallowWin32kSystemCalls` + `DisallowFsctlSystemCalls`.
  - PE hardening: `/guard:cf /guard:ehcont /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /CETCOMPAT /Qspectre /GS /sdl /DEPENDENTLOADFLAG:0x800 /Brepro`. Release builds compile out `--no-mitigations`.
  - Permanent `SE_PRIVILEGE_REMOVED` privilege stripping, protected user-only process (`0x101001`) and thread DACLs, and non-breakaway browser `JobGuard` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_ACTIVE_PROCESS`).
  - Handle-pinned `WinVerifyTrust` Authenticode checks enforcing **ETH Zürich** (`CN`/`O` + Code Signing EKU + pinned thumbprint annotation) on `SafeExamBrowser.exe`/`seb_x64.dll` and **Google LLC** / **Microsoft Corporation** on auto-detected Chrome/Edge.
  - TOCTOU/hardlink-safe file I/O (`FILE_FLAG_OPEN_REPARSE_POINT`, `nNumberOfLinks == 1`, owner + non-NULL DACL verification, `GetFinalPathNameByHandleW`), length-prefixed per-user DPAPI cache sealing (`dpapi_mac_b64` with app-specific entropy), and `WerRegisterExcludedMemoryBlock` + `PAGE_NOACCESS` guard pages for the session console token.
  - `--check-env` reports live signature, Code Integrity/HVCI, UEFI Secure Boot, `OutsideIn` kernel probe, and mitigation enforcement states.

- **Stealth CDP Proxy (`--launch`)**
  - Discovers the CDP WebSocket via `DevToolsActivePort` (`FILE_FLAG_OPEN_REPARSE_POINT`, `nNumberOfLinks == 1`, strict `ws_path` check) and verifies listener PID ownership via `GetExtendedTcpTable` (`AF_INET` and `AF_INET6`).
  - Strict RFC 6455 validation: `Sec-WebSocket-Accept`, exact `Connection: upgrade`, rejects masked server-to-client frames, non-zero RSV bits, fragmented/oversized control frames, and invalid continuations.
  - Attaches via `Target.setAutoAttach` without calling `Runtime.enable`; strict TLS verification by default (opt-in `--insecure`).
  - Origin-validated CORS `OPTIONS` preflights and origin-checked `X-SafeExamBrowser-ConfigKeyHash` / `RequestHash` injection.
  - State-aware HTML `<head>` scanner (skips comments, `<script>`, `<style>`, `<textarea>`, `<title>`, `<xmp>`, `<noscript>`, `<template>`, `<svg>`, and quoted attributes) accepting `text/html` and `application/xhtml+xml`.
  - Preserves enforcing `Content-Security-Policy` headers by merging LF-normalized `'sha256-...'` hashes (cloning `default-src` into `script-src-elem` rather than widening other fetch directives).
  - `WeakMap`-backed `Function.prototype.toString` stealth (zero own-property `toString` fingerprints), private closure-captured component reference (`--expose-cmp` opt-in), and opt-in length-only WebCrypto logging (`--log-crypto`).
  - Origin-scoped `/__seb_console` forwarding authenticated by a 128-bit `X-Seb-Console-Token` header (`const_time_eq`), `Sec-Fetch-Site: same-origin`, `Content-Type: application/json`, 8 KiB cap, 60 msg/sec rate limit, consecutive duplicate folding, and C0/DEL/C1/BiDi sanitization.
  - Blocks unsafe `--browser-arg` switches unless `--allow-unsafe-browser-args` is passed.

---

## Project Layout

```text
cpp/
├── build-msvc.ps1      Standalone MSVC C++26 build & smoke-test script
└── src/
    ├── main.cpp        CLI orchestration, worker pool, split cache coordination
    ├── cli.hpp         Version, USAGE, output formatting, --cache-info, --check-env
    ├── hardening.hpp   VEH handler, mitigations, privilege stripping, DACLs, diagnostics
    ├── fs_secure.hpp   Reparse/hardlink checks, atomic user-only writes, secure readers
    ├── ansi.hpp        TTY-aware ANSI color helpers (NO_COLOR / --no-color)
    ├── cdp.hpp         LaunchOptions and CDP event proxy loop
    ├── cdp_js.hpp      DEFUSER_JS, STEALTH_JS, HTML scanner, CSP merger, fast-scanner
    ├── cdp_ws.hpp      WinSock2 HTTP/WebSocket client (WSASend, RFC 6455)
    ├── cdp_proc.hpp    GetExtendedTcpTable PID check, JobGuard, browser discovery/lockdown
    ├── seb.hpp         SEB root detection, container unpacking, PE salt scan, tree hash
    ├── plist.hpp       XML plist parser & .NET-compatible ConfigKey serializer
    ├── inflate.hpp     RFC 1951/1952 Inflate/Gzip decompressor (slicing-by-8 CRC-32)
    ├── json.hpp        RFC 8259 JSON parser/serializer (SWAR scanning, depth guard)
    ├── num_parse.hpp   Strict finite std::from_chars floating-point parser
    ├── win_crypto.hpp  CNG crypto, Base64, DPAPI, GuardedSecretBuffer, PE metadata
    ├── win_trust.hpp   WinVerifyTrust, ETH Zürich & browser Authenticode verification
    └── win_nt.hpp      Direct ntdll.dll wrappers for files, sections, registry, waits
```

---

## Building

### Prerequisites
- **Windows 10 / 11 (x64)**
- **Visual Studio 2022 17.10+** or **Visual Studio 2026** (IDE or Build Tools) with **Desktop development with C++**
- **Official Safe Exam Browser installation** matching the target portal (auto-detected or passed via `--root`)
- **Google Chrome** or **Microsoft Edge** (required only for `--launch`)

### Compile & Verify

```powershell
.\cpp\build-msvc.ps1 -Configuration Release -Clean -Test -Analyze -Werror
```

Output binary: `cpp\build-msvc\seb_keys.exe`

Build flags:
- `-Configuration Debug|Release|RelWithDebInfo|MinSizeRel`
- `-Std 23|26` (default: `26`)
- `-Pgo Gen|Use` (optional profile-guided optimization)
- `-OutDir <path>`, `-DynamicRuntime`, `-Werror`, `-Analyze`, `-Asan` (symbolized), `-Clean`, `-Test` (runs `--help`, missing-arg, and `--check-env` smoke checks)

---

## Usage

```text
usage: seb_keys [<seb>] [options]
```

### Quick Start

```powershell
# Inspect SEB install, signatures, HVCI/mitigations, browser, and cache
.\cpp\build-msvc\seb_keys.exe --check-env

# Derive ConfigKey and BrowserExamKey as JSON with phase timings
.\cpp\build-msvc\seb_keys.exe exam.seb --json --timing

# Inspect .seb metadata without scanning the SEB installation
.\cpp\build-msvc\seb_keys.exe exam.seb --info

# Launch Chrome/Edge with CDP header proxy and console forwarding
.\cpp\build-msvc\seb_keys.exe exam.seb --launch --verbose
```

### CLI Reference

#### Core Options
| Flag | Description |
| :--- | :--- |
| `--root <path>` | Override SEB installation root directory |
| `--no-cache` | Disable reading and writing the tree cache |
| `--verify-cache` | Force SHA-256 check of cached tree blob on hit |
| `--cache-path <path>` | Custom cache JSON path |
| `--clear-cache` | Remove cache JSON and sidecar blob file |

#### Output Options
| Flag | Description |
| :--- | :--- |
| `--format <fmt>` | Output format: `kv\|json\|env\|ps\|cmd\|plain` (default: `kv`) |
| `--json` | Shorthand for `--format json` |
| `--key-only <which>` | Print only `config` or `browser` key (no prefix) |
| `--output`, `-o <path>` | Write stdout output atomically to a file |
| `--info` | Print parsed `.seb` metadata without launching |
| `--dump-xml` | Output decompressed/decrypted plist XML |
| `--request-hash <url>` | Print SEB config/request header hashes for `<url>` |
| `--timing` | Print phase timing breakdown to `stderr` |
| `--no-color` | Disable ANSI colors in terminal output |
| `-q`, `--quiet` | Suppress informational `stderr` output |
| `-v`, `--verbose` | Enable detailed diagnostics |

#### Browser / CDP Options (`--launch`)
| Flag | Description |
| :--- | :--- |
| `--launch` | Launch Chrome/Edge with CDP SEB header proxy |
| `--url <url>` | Override `startURL` from `.seb` |
| `--route <pattern>` | Intercept URL pattern (repeatable; default: `https://sarathi.parivahan.gov.in/*`) |
| `--browser <path>` | Explicit Chrome/Edge executable path |
| `--profile-dir <path>` | Custom browser profile directory |
| `--browser-arg <arg>` | Pass extra argument to browser (repeatable) |
| `--port <n>` | Fixed CDP remote debugging port (default: `0`) |
| `--cdp-timeout <ms>` | CDP startup timeout in ms (default: `15000`) |
| `--headless` | Launch browser with `--headless=new` |
| `--no-defuser` | Skip HTML `DEFUSER_JS` injection |
| `--no-console-forward` | Disable forwarding browser console to `stderr` |
| `--no-auto-navigate` | Stay on `about:blank` after attaching CDP |
| `--dump-headers` | Log injected SEB headers for intercepted requests |
| `--insecure` | Allow TLS certificate errors in browser (opt-in) |
| `--expose-cmp` | Expose captured Angular component on `window.__cmp` |
| `--log-crypto` | Log WebCrypto PBKDF2/JSON sizes (opt-in) |
| `--allow-unsigned-seb` | Skip Authenticode check on SEB binaries |
| `--allow-unsafe-browser-args` | Allow restricted Chrome flags in `--browser-arg` |
| `--no-mitigations` | Disable process hardening mitigations (Debug builds only) |

#### Diagnostics
| Flag | Description |
| :--- | :--- |
| `--check-env`, `--doctor` | Inspect SEB install, signatures, browser, cache, HVCI, and mitigations |
| `--cache-info` | Inspect cache file metadata and integrity |
| `-V`, `--version` | Show version and build information |
| `-h`, `--help` | Show CLI usage summary and exit |

---

## License

MIT — see [LICENSE](LICENSE).
