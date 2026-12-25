# seb_keys — Native C++26 SEB Emulator & CDP Proxy

![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6)
![Standard](https://img.shields.io/badge/C%2B%2B-26%20(MSVC)-blue)
![Version](https://img.shields.io/badge/Version-2.1.0-green)
![Binary](https://img.shields.io/badge/Binary-927%20KB%20Static-informational)
![Dependencies](https://img.shields.io/badge/Dependencies-Windows%20OS%20DLLs%20Only-success)
![License](https://img.shields.io/badge/License-MIT-green)

A standalone, zero-dependency Windows x64 C++26 utility that derives Safe Exam Browser (SEB) `ConfigKey` and `BrowserExamKey` values directly from a local SEB installation and unencrypted/gzipped `.seb` configuration (`xml`, `plnd`, `gzip`), and optionally launches Chromium/Edge behind a raw WinSock2 Chrome DevTools Protocol (CDP) proxy targeting the **Sarathi Parivahan Learner's License (LL) Test**.

The MSVC Release build compiles into a single static executable (`seb_keys.exe`) linked solely against built-in Windows system libraries (`advapi32.lib`, `bcrypt.lib`, `crypt32.lib`, `version.lib`, `wintrust.lib`, `ws2_32.lib`, plus runtime-resolved `ntdll.dll`). No Python, Node.js, Playwright/Patchright, or external compiler runtime DLLs are required.

> **Disclaimer**
> This repository is provided for security research and educational reverse-engineering only. Do not run it against live production endpoints.

---

## Features

- **Native SEB Key Derivation**
  - Parses unencrypted `.seb` containers: raw XML plist, `plnd`, and RFC 1952 `gzip` (up to 8 nested layers, 64 MiB input cap, 128 MiB inflate bomb guard).
  - Extracts the 40-hex-character integrity salt directly from `seb_x64.dll`'s `.text` section via `NtMapViewOfSection` with overflow-safe PE bounds checking.
  - Computes canonical `.NET`-compatible `ConfigKey` JSON using Windows `CompareStringEx` invariant ordering and SHA-256.
  - Fingerprints the local SEB installation tree in parallel worker threads (`NtQueryDirectoryFile`, reusable `BCRYPT_HASH_REUSABLE_FLAG` SHA-256 handles, PE version info via `version.dll`, and Authenticode signer SHA-1 thumbprints via `crypt32.dll`).

- **Performance**
  - Slicing-by-8 CRC-32 with full RFC 1952 `FHCRC`, `CRC-32`, and `ISIZE` validation, plus `dist == 1` `memset` RLE fast paths in `inflate.hpp`.
  - Strict RFC 4648 `base64_decode()` validation, SWAR 8-byte boundary scanning in `json.hpp`, and escape-free / entity-free fast paths in `json.hpp` and `plist.hpp`.
  - Zero-copy `ConfigKey` serialization without deep-copying the parsed `PlistDict`, and `unordered_map` duplicate-key checks for large dicts.
  - Single-call `GetFileAttributesW` cache probe with deferred tree blob decoding and hashing on full cache hits.
  - Reusable `WsClient::tx_buf`, transparent `std::string_view` `header_cache` lookup, and allocation-free header matching in the CDP hot path.

- **OS & Process Hardening**
  - `SetProcessMitigationPolicy`: ACG (`ProhibitDynamicCode`), strict handle checks, `NoRemoteImages`, `NoLowMandatoryLabelImages`, `PreferSystem32Images`, disabled extension points, `MicrosoftSignedOnly`, strict CFG, non-system font blocking, and redirection trust (enforced unconditionally in Release builds; `--no-mitigations` is compiled only in Debug builds).
  - PE hardening: `/guard:cf /guard:ehcont /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /CETCOMPAT /Qspectre /GS /sdl /DEPENDENTLOADFLAG:0x800 /Brepro`.
  - Post-launch lockdown disables child process creation and Win32k syscalls on `seb_keys.exe` (and immediately in non-`--launch` mode).
  - User-only protected DACLs on threads, profile directories, and atomic cache/output writes (`CREATE_NEW`, `FlushFileBuffers`, `MOVEFILE_WRITE_THROUGH`, reparse-point ancestor checks, and `GetFinalPathNameByHandleW` verification).
  - Local cache authenticated with owner/DACL verification plus a per-user DPAPI-sealed SHA-256 binding (`dpapi_mac_b64`).
  - `WinVerifyTrust` Authenticode chain verification on `SafeExamBrowser.exe` and `seb_x64.dll` (override with `--allow-unsigned-seb`).
  - Probes Windows 11 24H2+ OutsideIn (`TokenIsTamperProtected` / `0x20024`) in `--check-env`; kept off the spawned multi-process Chrome browser because Chromium's sandbox/IPC and `AssignProcessToJobObject` fail under OutsideIn.
  - Child browser launched `CREATE_SUSPENDED` with `STARTUPINFOEXW` mitigations and bound to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` job object; unsafe `--browser-arg` flags are blocked unless `--allow-unsafe-browser-args` is supplied.

- **Stealth CDP Proxy (`--launch`)**
  - Discovers the browser WebSocket via `DevToolsActivePort` (`--remote-debugging-port=0` or `--port <n>`) with RFC 6455 `Sec-WebSocket-Accept` validation, RSV/control-frame enforcement, and Close echoing.
  - Attaches via `Target.setAutoAttach` (supporting tabs/popups) without calling `Runtime.enable`.
  - Strict TLS verification by default (pass `--insecure` to ignore certificate errors).
  - Injects `STEALTH_JS` via `Page.addScriptToEvaluateOnNewDocument` and intercepts configured `--route` patterns via `Fetch.enable`: answers CORS `OPTIONS` preflights with allowlisted origins only, injects `X-SafeExamBrowser-ConfigKeyHash` and `X-SafeExamBrowser-RequestHash`, and injects `DEFUSER_JS` after `<head>` (or after `<!doctype ...>` if `<head>` is absent, skipping HTML comments).
  - Preserves `Content-Security-Policy` headers by merging the injected script's `'sha256-...'` hash into `script-src-elem` / `script-src` / `default-src` instead of stripping CSP outright.
  - Keeps captured component references and crypto interception private by default (opt in with `--expose-cmp` and `--log-crypto`).
  - Forwards `console.{log,info,warn,error,debug}` plus bounded/deduplicated uncaught `error` and `unhandledrejection` events to `stderr` via an origin-scoped, 128-bit token-authenticated `/__seb_console` POST (control bytes sanitized, `level` allowlisted, returns `204`, never leaves the machine; disable with `--no-console-forward`).
  - Bounds queued `pending_bodies` by both entry count (256) and estimated byte size (16 MiB).

---

## Project Layout

```
cpp/
├── build-msvc.ps1      Standalone MSVC C++26 build & smoke-test script (no CMake needed)
└── src/
    ├── main.cpp        CLI parsing, mitigations, diagnostics, cache, worker pool
    ├── cdp.hpp         WinSock2 HTTP/WebSocket CDP proxy, JobGuard, STEALTH_JS, DEFUSER_JS
    ├── seb.hpp         SEB root detection, container unpacking, PE salt scan, tree hash
    ├── plist.hpp       XML plist parser & canonical .NET-compatible ConfigKey serializer
    ├── inflate.hpp     RFC 1951/1952 Inflate/Gzip decompressor (slicing-by-8 CRC-32)
    ├── json.hpp        RFC 8259 JSON parser/serializer (SWAR scanning, depth guard)
    ├── num_parse.hpp   Strict finite std::from_chars floating-point parser
    ├── win_crypto.hpp  CNG (bcrypt.dll) & crypt32.dll crypto, Base64, PE metadata
    └── win_nt.hpp      Direct ntdll.dll wrappers for files, sections, registry, waits
```

---

## Building

### Prerequisites
- **Windows 10 / 11 (x64)**
- **Visual Studio 2022 17.10+** or **Visual Studio 2026** (IDE or Build Tools) with the **Desktop development with C++** workload.
- **Exact Safe Exam Browser installation** matching the target portal (auto-detected from the registry / `Program Files`, or passed via `--root`).
- **Google Chrome** or **Microsoft Edge** (required only for `--launch`).

### Compile & Verify

```powershell
.\cpp\build-msvc.ps1 -Configuration Release -Clean -Test -Analyze -Werror
```

Output binary: `cpp\build-msvc\seb_keys.exe`

Supported build flags: `-Configuration Debug|Release|RelWithDebInfo|MinSizeRel`, `-Std 23|26`, `-OutDir <path>`, `-DynamicRuntime`, `-Werror`, `-Analyze`, `-Asan`, `-Clean`, `-Test`.

---

## Usage

```text
usage: seb_keys [<seb>] [options]
```

### Quick Start

```powershell
# Verify local SEB installation, salt extraction, browser, and cache
.\cpp\build-msvc\seb_keys.exe --check-env

# Compute ConfigKey and BrowserExamKey as JSON
.\cpp\build-msvc\seb_keys.exe exam.seb --json --timing

# Launch browser with CDP header proxy and console forwarding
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
| `--clear-cache` | Remove cache file (standalone or before run) |

#### Output Options
| Flag | Description |
| :--- | :--- |
| `--format <fmt>` | Output format: `kv\|json\|env\|ps\|cmd\|plain` (default: `kv`) |
| `--json` | Shorthand for `--format json` |
| `--key-only <which>` | Print only `config` or `browser` key (no prefix) |
| `--output`, `-o <path>` | Write stdout output atomically to a file |
| `--info` | Print parsed `.seb` metadata without launching |
| `--dump-xml` | Output decompressed plist XML |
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
| `--check-env`, `--doctor` | Inspect SEB install, browser, cache, and mitigations |
| `--cache-info` | Inspect cache file metadata and integrity |
| `-V`, `--version` | Show version and build information |
| `-h`, `--help` | Show CLI usage summary and exit |

---

## License

MIT — see [LICENSE](LICENSE).
