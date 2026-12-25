#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include "ansi.hpp"
#include "json.hpp"
#include "plist.hpp"
#include "seb.hpp"
#include "win_crypto.hpp"

#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace seb::cdp {

inline constexpr const char* DEFAULT_URL = "https://sarathi.parivahan.gov.in/onlinelltestbnd/exam/sebCheck";

inline constexpr const char* DEFUSER_JS = R"JS(
(() => {
  'use strict';
  const __SEB_CONSOLE_TOKEN = "__SEB_CONSOLE_TOKEN__";
  const __SEB_EXPOSE_CMP = __SEB_EXPOSE_CMP__;
  const __SEB_LOG_CRYPTO = __SEB_LOG_CRYPTO__;
  let __sebCmpRef = null;
// --- STEALTH UTILITY (must come first) ---
  const __sebNativeMap = new WeakMap();
  const __sebOrigToString = Function.prototype.toString;
  const __sebWrappedToString = function toString() {
    if (__sebNativeMap.has(this)) return __sebNativeMap.get(this);
    return Reflect.apply(__sebOrigToString, this, arguments);
  };
  __sebNativeMap.set(__sebWrappedToString, 'function toString() { [native code] }');
  try {
    Object.defineProperty(Function.prototype, 'toString', {
      value: __sebWrappedToString,
      configurable: true,
      writable: true
    });
  } catch {}
  const stealth = (fn, name) => {
    __sebNativeMap.set(fn, `function ${name}() { [native code] }`);
    return fn;
  };
const _origFetch = window.fetch;
 window.fetch = function (input, init) {
  const url = typeof input === "string" ? input : input?.url || "";
  if (url.includes("favicon.ico")) {
    return Promise.resolve(new Response("", { status: 200, statusText: "OK" }));
  }
  return Reflect.apply(_origFetch, this, arguments);
};
  // 0. FORWARD BROWSER CONSOLE TO CMD (without CDP Runtime.enable)
  (function forwardConsole() {
    const formatArgs = (args) => {
      const parts = [];
      let skipStyles = 0;
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (i === 0 && typeof a === 'string' && a.includes('%c')) {
          const matches = a.match(/%c/g);
          skipStyles = matches ? matches.length : 0;
          parts.push(a.replace(/%c/g, ''));
          continue;
        }
        if (skipStyles > 0) {
          skipStyles--;
          continue;
        }
        if (a === null) parts.push('null');
        else if (a === undefined) parts.push('undefined');
        else if (typeof a === 'string' || typeof a === 'number' || typeof a === 'boolean') parts.push(String(a));
        else if (a instanceof Error) parts.push(`${a.name || 'Error'}: ${a.message || ''}`);
        else {
          try { parts.push(JSON.stringify(a)); } catch { parts.push('[object]'); }
        }
      }
      return parts.join(' ').trim();
    };
    const sendLog = (level, text) => {
      if (!text || typeof location !== 'object' || !/^https?:/i.test(location.origin || '')) return;
      try {
        Reflect.apply(_origFetch, window, [
          location.origin + '/__seb_console',
          { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Seb-Console-Token': __SEB_CONSOLE_TOKEN }, body: JSON.stringify({ level, text }), keepalive: true }
        ]).catch(() => {});
      } catch {}
    };
    for (const lvl of ['log', 'info', 'warn', 'error', 'debug']) {
      const orig = console[lvl];
      if (typeof orig !== 'function') continue;
      console[lvl] = stealth(function () {
        sendLog(lvl, formatArgs(arguments));
        return Reflect.apply(orig, this, arguments);
      }, lvl);
    }
    let errorCount = 0;
    const seenErrors = new Set();
    const sendError = (text) => {
      if (!text || errorCount >= 50 || seenErrors.has(text)) return;
      if (seenErrors.size >= 32) seenErrors.clear();
      seenErrors.add(text);
      errorCount++;
      sendLog('error', text);
    };
    window.addEventListener('error', (e) => {
      const msg = e && e.message ? String(e.message) : '';
      if (!msg) return;
      const src = e && e.filename ? ` (${e.filename}:${e.lineno || 0})` : '';
      sendError(`[uncaught] ${msg}${src}`);
    });
    window.addEventListener('unhandledrejection', (e) => {
      const r = e && e.reason;
      const msg = r instanceof Error
        ? `${r.name || 'Error'}: ${r.message || ''}`
        : String(r ?? 'unknown rejection');
      sendError(`[unhandledrejection] ${msg}`);
    });
  })();
  // 1. FAKE SEB ENVIRONMENT
  window.SafeExamBrowser = {
    version: "3.10.0",
    security: { isScreenCaptureAllowed: () => false, isVirtualMachine: () => false },
    browser: { isRunning: () => true }
  };

  // 2. CRYPTO INTERCEPTOR (opt-in via --log-crypto; no window globals exposed)
  (function interceptCrypto() {
     if (!__SEB_LOG_CRYPTO || !window.crypto || !window.crypto.subtle) return;
     let seenPassphrase = false;
     let seenSalt = false;

     const origImportKey = crypto.subtle.importKey.bind(crypto.subtle);
     crypto.subtle.importKey = stealth(async function (format, keyData, algorithm, extractable, keyUsages) {
       if (format === 'raw' && algorithm && algorithm.name === 'PBKDF2' && !seenPassphrase) {
         try {
           const passphrase = new TextDecoder().decode(keyData);
           seenPassphrase = true;
           console.log('[defuser] CAPTURED PBKDF2 PASSPHRASE len=' + passphrase.length);
         } catch (e) {}
       }
       return origImportKey(format, keyData, algorithm, extractable, keyUsages);
     }, 'importKey');

     const origDeriveKey = crypto.subtle.deriveKey.bind(crypto.subtle);
     crypto.subtle.deriveKey = stealth(async function (algorithm, baseKey, derivedKeyType, extractable, keyUsages) {
       if (algorithm && algorithm.name === 'PBKDF2' && algorithm.salt && !seenSalt) {
         try {
           const salt = new TextDecoder().decode(algorithm.salt);
           seenSalt = true;
           console.log('[defuser] CAPTURED PBKDF2 SALT len=' + salt.length);
         } catch (e) {}
       }
       return origDeriveKey(algorithm, baseKey, derivedKeyType, extractable, keyUsages);
     }, 'deriveKey');

     const origEncrypt = crypto.subtle.encrypt.bind(crypto.subtle);
     crypto.subtle.encrypt = stealth(async function (algorithm, key, data) {
       try {
         const text = new TextDecoder().decode(data);
         if (text.includes('{')) {
           console.log('[defuser] ENCRYPTING JSON bytes=' + text.length);
         }
       } catch (e) {}
       return origEncrypt(algorithm, key, data);
     }, 'encrypt');

     const origDecrypt = crypto.subtle.decrypt.bind(crypto.subtle);
     crypto.subtle.decrypt = stealth(async function (algorithm, key, data) {
       const result = await origDecrypt(algorithm, key, data);
       try {
         const text = new TextDecoder().decode(result);
         if (text.includes('{')) {
           console.log('[defuser] DECRYPTED JSON bytes=' + text.length);
         }
       } catch (e) {}
       return result;
     }, 'decrypt');
   })();
  // 3. CAPTURE ANGULAR COMPONENT (kept in closure unless --expose-cmp is set)
  (function captureComponent() {
    const origCall = Function.prototype.call;
    const origApply = Function.prototype.apply;
    const check = (thisArg) => {
      if (__sebCmpRef || !thisArg || typeof thisArg !== 'object') return;
      if (thisArg.forceLogout || thisArg.onFinalSubmit || thisArg.pollFrame || thisArg.proctorService) {
        __sebCmpRef = thisArg;
        if (__SEB_EXPOSE_CMP) {
          window.__cmp = thisArg;
        }
        console.log('[defuser] component captured.');
        // Capture is one-time. Restore the native methods so the page does
        // not pay for the hook on every subsequent call/apply.
        Function.prototype.call = origCall;
        Function.prototype.apply = origApply;
      }
    };
    Function.prototype.call = stealth(function (thisArg) {
      check(thisArg);
      // `arguments` is already array-like; avoid allocating [thisArg, ...args]
      // on every .call() in the page.
      return Reflect.apply(origCall, this, arguments);
    }, 'call');

    Function.prototype.apply = stealth(function (thisArg, args) {
      check(thisArg);
      return Reflect.apply(origApply, this, arguments);
    }, 'apply');
  })();
 

  // 4. PATCH SERVICES (ONNX & CAMERA)
   (function patchProctoringServices() {
     const interval = setInterval(() => {
       if (__sebCmpRef && __sebCmpRef.proctorService && __sebCmpRef.anti) {
         clearInterval(interval);

         const proctorProto = Object.getPrototypeOf(__sebCmpRef.proctorService);
         if (proctorProto && typeof proctorProto.runProctorSpoofCheck === 'function' &&
             !proctorProto.runProctorSpoofCheck.__patched) {
           proctorProto.runProctorSpoofCheck = stealth(async function () {
             return { finalDecision: true, bufferReady: true, spoofDetected: false, probReal: 1.0 };
           }, 'runProctorSpoofCheck');
           proctorProto.runProctorSpoofCheck.__patched = true;
           console.log('[defuser] ONNX Proctor patched.');
         }

         const antiProto = Object.getPrototypeOf(__sebCmpRef.anti);
         if (antiProto && typeof antiProto.runCameraSecurityCheck === 'function' &&
             !antiProto.runCameraSecurityCheck.__patched) {
           antiProto.runCameraSecurityCheck = stealth(async function () {
             return { status: "ok", hasVirtualCamera: false, hasMultipleCameras: false, suspiciousDevices: [], replayLikely: false, browserTampered: false };
           }, 'runCameraSecurityCheck');
           antiProto.runCameraSecurityCheck.__patched = true;
           console.log('[defuser] Camera Security patched.');
         }
       }
     }, 500);
   })();

  // 5. DEFUSE TIMERS & CONTEXT MENU
  (function neutralizeTraps() {
    const hasDebugger = (src) => /\bdebugger\b/.test(src);
    const antiDebugCache = new WeakMap();
    function isAntiDebugFn(fn) {
      if (typeof fn !== 'function') return false;
      const cached = antiDebugCache.get(fn);
      if (cached !== undefined) return cached;
      let result = false;
      try {
        // Reflect.apply avoids the page-wide Function.prototype.call hook.
        result = hasDebugger(Reflect.apply(Function.prototype.toString, fn, []));
      } catch {}
      antiDebugCache.set(fn, result);
      return result;
    }
    function wrapTimer(orig, name) {
      return stealth(function (fn) {
        if (isAntiDebugFn(fn)) return 0;
        return Reflect.apply(orig, this, arguments);
      }, name);
    }

    window.setInterval = wrapTimer(window.setInterval, 'setInterval');
    window.setTimeout  = wrapTimer(window.setTimeout,  'setTimeout');
    window.requestAnimationFrame = wrapTimer(window.requestAnimationFrame, 'requestAnimationFrame');
    window.addEventListener('contextmenu', (e) => e.stopImmediatePropagation(), { capture: true });

    const origDP = Object.defineProperty;
    Object.defineProperty = stealth(function (obj, key, desc) {
      if (key === 'id' && desc && typeof desc.get === 'function' && obj instanceof Image) return obj;
      return Reflect.apply(origDP, this, arguments);
    }, 'defineProperty');
  })();

  // 6. DEFUSE KEYS & HISTORY & STORAGE
  window.addEventListener('keydown', (e) => {
    const tag = e.target?.tagName;
    if ((e.altKey && e.key === 'ArrowLeft') || (e.key === 'Backspace' && tag !== 'INPUT' && tag !== 'TEXTAREA')) {
      e.stopImmediatePropagation();
    }
  }, { capture: true });

  const DUMMY_UID = /^s\d+_\d+_[a-z0-9]+$/i;
  const origPush = History.prototype.pushState;
  History.prototype.pushState = stealth(function (state, title, url) {
    if (state && typeof state === 'object' && DUMMY_UID.test(state.uid || '')) return;
    return Reflect.apply(origPush, this, arguments);
  }, 'pushState');

  try {
    const origAssign = Location.prototype.assign;
    if (typeof origAssign === 'function') {
      Location.prototype.assign = stealth(function (u) {
        if (/SebSetupInstructions|\/logout/i.test(String(u))) return;
        return Reflect.apply(origAssign, this, arguments);
      }, 'assign');
    }
  } catch {}

  const origGet = Storage.prototype.getItem;
  Storage.prototype.getItem = stealth(function (k) {
    if (k === 'seb_error_reason') return null;
    return Reflect.apply(origGet, this, arguments);
  }, 'getItem');

  // 7. DEFUSE FINGERPRINTS & CAMERA LABELS
   try {
     const trackDesc = Object.getOwnPropertyDescriptor(MediaStreamTrack.prototype, 'label');
     if (trackDesc && trackDesc.get) {
       Object.defineProperty(MediaStreamTrack.prototype, 'label', {
         get: stealth(function () { return 'Integrated Webcam'; }, 'get'),
         configurable: true
       });
     }
   } catch {}
 
   try { if (navigator.webdriver) Object.defineProperty(Navigator.prototype, 'webdriver', { get: () => false, configurable: true, enumerable: true }); } catch {}


  // 8. Neutralize WebGPU / WebNN availability for isolated testing
  try {
    Object.defineProperty(navigator, 'gpu', { value: undefined, configurable: true });
  } catch {}
  try {
    Object.defineProperty(navigator, 'ml', { value: undefined, configurable: true });
  } catch {}

  // 9. Stub heavy ML constructors cleanly without background intervals
  const noopAsync = async () => {};
  const makeStub = (name) =>
    stealth(function () {
      console.log('[defuser] stub-ctor', name);
      return {
        setOptions: () => {},
        onResults: () => {},
        initialize: noopAsync,
        reset: () => {},
        send: noopAsync,
        close: noopAsync,
      };
    }, name);

  for (const clsName of ['Solution', 'FaceMesh']) {
    if (typeof globalThis[clsName] === 'function') {
      try {
        globalThis[clsName] = makeStub(clsName);
      } catch {}
    }
  }

  // . Disable CSS animations/transitions to reduce frame/repaint noise during tests
  const style = document.createElement('style');
  style.id = 'test-defuser-no-anim';
  style.textContent = `
    *, *::before, *::after {
      animation: none !important;
      transition: none !important;
    }
  `;
  const attachStyle = () => {
    const root = document.head || document.documentElement;
    if (root) root.appendChild(style);
  };
  if (document.head || document.documentElement) {
    attachStyle();
  } else {
    document.addEventListener('DOMContentLoaded', attachStyle, { once: true });
  }

  console.log('[defuser] All stealth bypasses active. Waiting for crypto payloads...');
})();
)JS";

inline constexpr const char* STEALTH_JS = R"JS(
(() => {
  'use strict';
  try {
    if (navigator.webdriver) {
      Object.defineProperty(Navigator.prototype, 'webdriver', {
        get: () => false,
        configurable: true,
        enumerable: true
      });
    }
  } catch {}
  try {
    if (!window.chrome) {
      Object.defineProperty(window, 'chrome', {
        value: { runtime: {}, app: { isInstalled: false }, csi: () => ({}), loadTimes: () => ({}) },
        configurable: true,
        enumerable: true,
        writable: true
      });
    }
  } catch {}
  try {
    if (!navigator.languages || navigator.languages.length === 0) {
      Object.defineProperty(Navigator.prototype, 'languages', {
        get: () => ['en-US', 'en'],
        configurable: true
      });
    }
  } catch {}
  try {
    for (const obj of [window, document]) {
      for (const k of Object.getOwnPropertyNames(obj)) {
        if (/^(\$?cdc_|__webdriver|__selenium|__fxdriver|__playwright|domAutomation)/.test(k)) {
          try { delete obj[k]; } catch {}
        }
      }
    }
  } catch {}
})();
)JS";

inline std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(plist::kLowerAsciiLut[static_cast<unsigned char>(c)]);
    }
    return s;
}

// ASCII-only case-insensitive search using the shared lookup table.
inline size_t find_ci_ascii(std::string_view hay, std::string_view needle, size_t pos = 0) noexcept {
    if (needle.empty()) return pos <= hay.size() ? pos : std::string_view::npos;
    if (pos > hay.size() || hay.size() - pos < needle.size()) return std::string_view::npos;
    const auto& lut = plist::kLowerAsciiLut;
    const uint8_t first = lut[static_cast<unsigned char>(needle[0])];
    const size_t limit = hay.size() - needle.size();
    for (size_t i = pos; i <= limit; ++i) {
        if (lut[static_cast<unsigned char>(hay[i])] != first) continue;
        size_t j = 1;
        while (j < needle.size() &&
               lut[static_cast<unsigned char>(hay[i + j])] == lut[static_cast<unsigned char>(needle[j])]) {
            ++j;
        }
        if (j == needle.size()) return i;
    }
    return std::string_view::npos;
}

inline constexpr DWORD_PTR kProcThreadAttrAntiTamper = 0x20024; // PsAttributeIsolationConfiguration (Win11 24H2+)
inline constexpr auto kTokenIsTamperProtected = static_cast<TOKEN_INFORMATION_CLASS>(53);

struct AntiTamperPolicy {
    ULONG Size = 28;
    ULONG Enable = 1;
    ULONG DebugPolicy = 0;
    // AllowHandleAccess (bit 2) | AllowWindowMessages (bit 3) | AllowSyntheticInput (bit 4)
    // so Chromium stays interactive while blocking UIAccess/external hooks and memory opens.
    ULONG UiPolicy = 0x1C;
    ULONG ProcessPolicy = 0;
    ULONG SigningPolicy = 0;
    ULONG SigningLevel = 0;
};
static_assert(sizeof(AntiTamperPolicy) == 28);

// Probes Windows 11 OutsideIn (PsAttributeIsolationConfiguration) support via TokenIsTamperProtected.
// Distinguishes OS lack of support (ERROR_INVALID_PARAMETER / ERROR_INVALID_FUNCTION) from valid val=0.
inline bool query_outside_in_status(bool* out_enabled = nullptr, bool* out_supported = nullptr) noexcept {
    if (out_enabled) *out_enabled = false;
    if (out_supported) *out_supported = false;
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    nt::NtHandle tok_h(tok);
    ULONG val = 0;
    DWORD ret_len = 0;
    BOOL ok = GetTokenInformation(tok_h.get(), kTokenIsTamperProtected, &val, sizeof(val), &ret_len);
    if (!ok) return false;
    if (out_supported) *out_supported = true;
    if (out_enabled) *out_enabled = (val != 0);
    return true;
}

inline std::string extract_origin(std::string_view url) {
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) return {};
    std::string scheme = to_lower_ascii(std::string(url.substr(0, scheme_end)));
    if (scheme != "http" && scheme != "https") return {};
    size_t auth_start = scheme_end + 3;
    size_t auth_end = url.find_first_of("/?#", auth_start);
    std::string_view authority = (auth_end == std::string_view::npos)
        ? url.substr(auth_start)
        : url.substr(auth_start, auth_end - auth_start);
    if (authority.empty() || authority.find('*') != std::string_view::npos) return {};
    if (authority.find('@') != std::string_view::npos) return {};
    for (unsigned char ch : authority) {
        if (ch <= 0x20 || ch == 0x7F) return {};
    }
    std::string host = to_lower_ascii(std::string(authority));
    if (scheme == "https" && host.ends_with(":443")) host.resize(host.size() - 4);
    if (scheme == "http" && host.ends_with(":80")) host.resize(host.size() - 3);
    size_t colon = host.rfind(':');
    size_t name_end = (colon != std::string::npos && host.find(']') == std::string::npos) ? colon : host.size();
    if (name_end > 1 && host[name_end - 1] == '.') {
        host.erase(name_end - 1, 1);
    }
    return scheme + "://" + host;
}

inline void append_json_id_fast(std::string& dst, std::string_view id) {
    bool clean = true;
    for (unsigned char ch : id) {
        if (ch < 0x20 || ch == '"' || ch == '\\') {
            clean = false;
            break;
        }
    }
    if (clean) {
        dst.push_back('"');
        dst.append(id);
        dst.push_back('"');
    } else {
        json::append_escaped(dst, id);
    }
}

// Targeted JSON scanner for common Fetch.requestPaused GET/POST request events.
// Avoids allocating a full DOM tree on static asset requests.
inline bool try_scan_simple_request_paused(
    std::string_view msg,
    std::string_view& out_session_id,
    std::string_view& out_request_id,
    std::string_view& out_method,
    std::string_view& out_url
) noexcept {
    if (msg.find("\"Fetch.requestPaused\"") == std::string_view::npos) return false;
    // Defer responses, OPTIONS preflights, console bridge, and escaped strings to full parser.
    if (msg.find("\"responseStatusCode\"") != std::string_view::npos) return false;
    if (msg.find("\"OPTIONS\"") != std::string_view::npos) return false;
    if (msg.find("/__seb_console") != std::string_view::npos) return false;

    auto extract_simple_str = [&](std::string_view key, size_t from, std::string_view& dst) -> bool {
        size_t k = msg.find(key, from);
        if (k == std::string_view::npos) return false;
        size_t p = k + key.size();
        while (p < msg.size() && (msg[p] == ' ' || msg[p] == '\t')) ++p;
        if (p >= msg.size() || msg[p] != ':') return false;
        ++p;
        while (p < msg.size() && (msg[p] == ' ' || msg[p] == '\t')) ++p;
        if (p >= msg.size() || msg[p] != '"') return false;
        size_t s = p + 1;
        size_t e = s;
        while (e < msg.size() && msg[e] != '"') {
            if (msg[e] == '\\' || static_cast<unsigned char>(msg[e]) < 0x20) return false;
            ++e;
        }
        if (e >= msg.size()) return false;
        dst = msg.substr(s, e - s);
        return true;
    };

    out_session_id = {};
    (void)extract_simple_str("\"sessionId\"", 0, out_session_id);
    if (!extract_simple_str("\"requestId\"", 0, out_request_id)) return false;
    size_t req_obj = msg.find("\"request\"");
    if (req_obj == std::string_view::npos) return false;
    if (!extract_simple_str("\"method\"", req_obj, out_method)) return false;
    if (!extract_simple_str("\"url\"", req_obj, out_url)) return false;
    if (plist::iequals(out_method, "OPTIONS")) return false;
    return true;
}

inline bool is_allowed_console_level(std::string_view lvl) noexcept {
    return lvl == "log" || lvl == "info" || lvl == "warn" || lvl == "error" || lvl == "debug";
}

// Strips/escapes terminal control bytes (ANSI ESC, CR/LF, C0/DEL) before printing to stderr.
inline std::string sanitize_log_text(std::string_view s, size_t max_len = 4096) {
    std::string out;
    const size_t n = (std::min)(s.size(), max_len);
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '\t') {
            out.push_back(' ');
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            out.push_back('?');
            continue;
        }
        // UTF-8 C1 controls U+0080..U+009F (0xC2 0x80..0x9F, includes U+009B CSI)
        if (c == 0xC2 && i + 1 < n) {
            const unsigned char c2 = static_cast<unsigned char>(s[i + 1]);
            if (c2 >= 0x80 && c2 <= 0x9F) {
                out.push_back('?');
                ++i;
                continue;
            }
        }
        // UTF-8 BiDi overrides/isolates U+202A..U+202E and U+2066..U+2069
        if (c == 0xE2 && i + 2 < n) {
            const unsigned char c2 = static_cast<unsigned char>(s[i + 1]);
            const unsigned char c3 = static_cast<unsigned char>(s[i + 2]);
            if ((c2 == 0x80 && c3 >= 0xAA && c3 <= 0xAE) ||
                (c2 == 0x81 && c3 >= 0xA6 && c3 <= 0xA9)) {
                out.push_back('?');
                i += 2;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
    }
    if (s.size() > max_len) out.append("...");
    return out;
}

// Merges 'sha256-...' into script-src-elem / script-src / default-src while preserving
// every other CSP directive intact instead of stripping Content-Security-Policy outright.
inline std::string add_csp_script_hash(std::string_view csp_value, std::string_view hash_token) {
    std::vector<std::string> directives;
    size_t pos = 0;
    while (pos <= csp_value.size()) {
        size_t semi = csp_value.find(';', pos);
        std::string_view part = (semi == std::string_view::npos)
            ? csp_value.substr(pos)
            : csp_value.substr(pos, semi - pos);
        while (!part.empty() && std::isspace(static_cast<unsigned char>(part.front()))) part.remove_prefix(1);
        while (!part.empty() && std::isspace(static_cast<unsigned char>(part.back()))) part.remove_suffix(1);
        if (!part.empty()) directives.emplace_back(part);
        if (semi == std::string_view::npos) break;
        pos = semi + 1;
    }

    auto dir_name = [](std::string_view d) -> std::string_view {
        size_t sp = d.find_first_of(" \t");
        return sp == std::string_view::npos ? d : d.substr(0, sp);
    };
    auto append_hash = [&](std::string& d) {
        if (d.find(hash_token) != std::string::npos) return;
        size_t none_pos = find_ci_ascii(d, "'none'");
        if (none_pos != std::string_view::npos) {
            d.erase(none_pos, 6);
            while (!d.empty() && std::isspace(static_cast<unsigned char>(d.back()))) d.pop_back();
        }
        d.push_back(' ');
        d.append(hash_token);
    };

    bool updated = false;
    for (auto& d : directives) {
        std::string_view name = dir_name(d);
        if (plist::iequals(name, "script-src-elem") || plist::iequals(name, "script-src")) {
            append_hash(d);
            updated = true;
        }
    }
    if (!updated) {
        // Clone default-src into an explicit script-src-elem instead of mutating
        // default-src, so img/font/connect/frame/object fallbacks stay unchanged.
        for (const auto& d : directives) {
            if (plist::iequals(dir_name(d), "default-src")) {
                std::string cloned = "script-src-elem";
                std::string_view rest = d.substr(std::string_view("default-src").size());
                cloned.append(rest);
                append_hash(cloned);
                directives.push_back(std::move(cloned));
                updated = true;
                break;
            }
        }
    }
    if (!updated) {
        return std::string(csp_value);
    }

    std::string out;
    out.reserve(csp_value.size() + hash_token.size() + 32);
    for (size_t i = 0; i < directives.size(); ++i) {
        if (i > 0) out.append("; ");
        out.append(directives[i]);
    }
    return out;
}

inline std::string build_defuser_script_body(
    std::string_view console_token = {},
    bool expose_cmp = false,
    bool log_crypto = false
) {
    std::string js(DEFUSER_JS);
    auto replace_once = [&](std::string_view placeholder, std::string_view value) {
        size_t p = js.find(placeholder);
        if (p != std::string::npos) js.replace(p, placeholder.size(), value);
    };
    replace_once("__SEB_CONSOLE_TOKEN__", console_token);
    replace_once("__SEB_EXPOSE_CMP__", expose_cmp ? "true" : "false");
    replace_once("__SEB_LOG_CRYPTO__", log_crypto ? "true" : "false");

    std::string replaced;
    replaced.reserve(js.size() + 16);
    size_t last = 0;
    constexpr std::string_view needle = "</script";
    while (true) {
        size_t pos = find_ci_ascii(js, needle, last);
        if (pos == std::string::npos) break;
        const size_t after = pos + needle.size();
        const char next = (after < js.size()) ? js[after] : '>';
        if (next == '>' || next == '/' || std::isspace(static_cast<unsigned char>(next))) {
            replaced.append(js, last, pos - last);
            replaced += R"(<\/script)";
            last = after;
        } else {
            replaced.append(js, last, after - last);
            last = after;
        }
    }
    replaced.append(js, last, js.size() - last);
    // Normalize line endings to LF so SHA-256 matches the HTML parser's digest.
    std::string normalized;
    normalized.reserve(replaced.size());
    for (size_t i = 0; i < replaced.size(); ++i) {
        if (replaced[i] == '\r') {
            normalized.push_back('\n');
            if (i + 1 < replaced.size() && replaced[i + 1] == '\n') ++i;
        } else {
            normalized.push_back(replaced[i]);
        }
    }
    return normalized;
}

inline std::string build_defuser_tag(
    std::string_view console_token = {},
    bool expose_cmp = false,
    bool log_crypto = false
) {
    return "<script>" + build_defuser_script_body(console_token, expose_cmp, log_crypto) + "</script>";
}

[[nodiscard]] inline std::string inject_defuser_html(const std::string& html, const std::string& defuser_tag) {
    static constexpr std::string_view kSkipTags[] = {
        "script", "style", "textarea", "title", "xmp", "noscript", "template", "svg"
    };
    auto find_tag_close = [&](size_t from) -> size_t {
        char quote = 0;
        for (size_t p = from; p < html.size(); ++p) {
            char ch = html[p];
            if (quote != 0) {
                if (ch == quote) quote = 0;
            } else if (ch == '"' || ch == '\'') {
                quote = ch;
            } else if (ch == '>') {
                return p;
            }
        }
        return std::string::npos;
    };

    size_t pos = 0;
    while (pos < html.size()) {
        size_t lt = html.find('<', pos);
        if (lt == std::string::npos || lt + 1 >= html.size()) break;
        if (lt + 3 < html.size() && html.compare(lt, 4, "<!--") == 0) {
            size_t cmt_end = html.find("-->", lt + 4);
            if (cmt_end == std::string::npos) break;
            pos = cmt_end + 3;
            continue;
        }
        if (html[lt + 1] == '!' || html[lt + 1] == '?' || html[lt + 1] == '/') {
            size_t gt = find_tag_close(lt + 2);
            if (gt == std::string::npos) break;
            pos = gt + 1;
            continue;
        }
        size_t name_start = lt + 1;
        size_t name_end = name_start;
        while (name_end < html.size() &&
               (std::isalnum(static_cast<unsigned char>(html[name_end])) || html[name_end] == '-')) {
            ++name_end;
        }
        std::string_view tag_name(html.data() + name_start, name_end - name_start);
        size_t gt = find_tag_close(name_end);
        if (gt == std::string::npos) break;
        if (plist::iequals(tag_name, "head")) {
            std::string out;
            out.reserve(html.size() + defuser_tag.size());
            out.append(html, 0, gt + 1);
            out += defuser_tag;
            out.append(html, gt + 1, std::string::npos);
            return out;
        }
        bool self_close = (gt > name_end && html[gt - 1] == '/');
        bool skip_body = false;
        if (!self_close) {
            for (auto st : kSkipTags) {
                if (plist::iequals(tag_name, st)) {
                    skip_body = true;
                    break;
                }
            }
        }
        if (skip_body) {
            std::string close_needle = "</";
            close_needle.append(tag_name);
            size_t search = gt + 1;
            size_t found_close = std::string::npos;
            while (search < html.size()) {
                size_t cp = find_ci_ascii(html, close_needle, search);
                if (cp == std::string::npos) break;
                size_t after = cp + close_needle.size();
                if (after < html.size() &&
                    (html[after] == '>' || std::isspace(static_cast<unsigned char>(html[after])))) {
                    size_t cgt = html.find('>', after);
                    found_close = (cgt == std::string::npos) ? html.size() : (cgt + 1);
                    break;
                }
                search = after;
            }
            if (found_close == std::string::npos) break;
            pos = found_close;
            continue;
        }
        pos = gt + 1;
    }
    // Preserve standards mode when <head> is absent by inserting after <!DOCTYPE ...>.
    size_t start = 0;
    if (html.size() >= 3 &&
        static_cast<unsigned char>(html[0]) == 0xEF &&
        static_cast<unsigned char>(html[1]) == 0xBB &&
        static_cast<unsigned char>(html[2]) == 0xBF) {
        start = 3;
    }
    while (start < html.size() && std::isspace(static_cast<unsigned char>(html[start]))) ++start;
    std::string_view sv(html.data() + start, html.size() - start);
    if (sv.size() >= 9 && find_ci_ascii(sv.substr(0, 9), "<!doctype") == 0) {
        size_t gt = html.find('>', start + 9);
        if (gt != std::string::npos) {
            std::string out;
            out.reserve(html.size() + defuser_tag.size());
            out.append(html, 0, gt + 1);
            out += defuser_tag;
            out.append(html, gt + 1, std::string::npos);
            return out;
        }
    }
    std::string out;
    out.reserve(defuser_tag.size() + html.size());
    out += defuser_tag;
    out += html;
    return out;
}

[[nodiscard]] inline std::wstring find_chrome_exe() {
    const wchar_t* fixed_candidates[] = {
        LR"(C:\Program Files\Google\Chrome\Application\chrome.exe)",
        LR"(C:\Program Files (x86)\Google\Chrome\Application\chrome.exe)",
    };
    for (const wchar_t* c : fixed_candidates) {
        if (seb::is_file_w(c)) return c;
    }
    DWORD need = GetEnvironmentVariableW(L"LocalAppData", nullptr, 0);
    if (need > 0 && need < 32768) {
        std::wstring local(need, L'\0');
        DWORD n = GetEnvironmentVariableW(L"LocalAppData", local.data(), need);
        if (n > 0 && n < need) {
            local.resize(n);
            std::wstring p1 = seb::join_path_w(local, LR"(Google\Chrome\Application\chrome.exe)");
            if (seb::is_file_w(p1.c_str())) return p1;
            std::wstring p2 = seb::join_path_w(local, LR"(Microsoft\Edge\Application\msedge.exe)");
            if (seb::is_file_w(p2.c_str())) return p2;
        }
    }
    const wchar_t* edge_candidates[] = {
        LR"(C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe)",
        LR"(C:\Program Files\Microsoft\Edge\Application\msedge.exe)",
    };
    for (const wchar_t* c : edge_candidates) {
        if (seb::is_file_w(c)) return c;
    }
    throw std::runtime_error("Could not locate chrome.exe or msedge.exe");
}

inline void create_directories_w(const std::wstring& dir) {
    if (dir.empty() || seb::is_dir_w(dir.c_str())) return;
    std::wstring_view parent = seb::parent_path_w(dir);
    if (!parent.empty() && parent.size() < dir.size()) {
        create_directories_w(std::wstring(parent));
    }
    if (!CreateDirectoryW(dir.c_str(), nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS || !seb::is_dir_w(dir.c_str())) {
            throw std::runtime_error("CreateDirectoryW failed (err=" + std::to_string(err) + ")");
        }
    }
}

struct WsaGuard {
    WsaGuard() {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            throw std::runtime_error("WSAStartup failed");
        }
    }
    ~WsaGuard() { WSACleanup(); }
    WsaGuard(const WsaGuard&) = delete;
    WsaGuard& operator=(const WsaGuard&) = delete;
};

struct SocketGuard {
    SOCKET s = INVALID_SOCKET;
    SocketGuard() = default;
    explicit SocketGuard(SOCKET sock) noexcept : s(sock) {}
    ~SocketGuard() { reset(); }
    SocketGuard(const SocketGuard&) = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;
    SocketGuard(SocketGuard&& o) noexcept : s(std::exchange(o.s, INVALID_SOCKET)) {}
    SocketGuard& operator=(SocketGuard&& o) noexcept {
        if (this != &o) {
            reset();
            s = std::exchange(o.s, INVALID_SOCKET);
        }
        return *this;
    }
    void reset() noexcept {
        if (s != INVALID_SOCKET) {
            closesocket(s);
            s = INVALID_SOCKET;
        }
    }
    SOCKET get() const noexcept { return s; }
    SOCKET release() noexcept { return std::exchange(s, INVALID_SOCKET); }
};

[[nodiscard]] inline uint16_t free_local_port() {
    SocketGuard sg(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (sg.get() == INVALID_SOCKET) throw std::runtime_error("socket failed");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(sg.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        throw std::runtime_error("bind failed");
    }
    int len = sizeof(addr);
    if (getsockname(sg.get(), reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        throw std::runtime_error("getsockname failed");
    }
    return ntohs(addr.sin_port);
}

[[nodiscard]] inline SOCKET connect_local(uint16_t port, DWORD timeout_ms = 0) {
    SocketGuard sg(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (sg.get() == INVALID_SOCKET) throw std::runtime_error("socket failed");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (timeout_ms > 0) {
        u_long nb = 1;
        ioctlsocket(sg.get(), static_cast<long>(FIONBIO), &nb);
        int rc = connect(sg.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        if (rc != 0) {
            int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                throw std::runtime_error("connect failed");
            }
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET(sg.get(), &wfds);
            FD_SET(sg.get(), &efds);
            timeval tv{};
            tv.tv_sec = static_cast<long>(timeout_ms / 1000);
            tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
            int sel = select(0, nullptr, &wfds, &efds, &tv);
            if (sel <= 0 || FD_ISSET(sg.get(), &efds) || !FD_ISSET(sg.get(), &wfds)) {
                throw std::runtime_error("connect timeout/refused");
            }
            // select() write-ready doesn't guarantee success on Windows —
            // a RST can briefly appear writable. Verify via SO_ERROR.
            int sock_err = 0;
            int soe_len = sizeof(sock_err);
            if (getsockopt(sg.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&sock_err), &soe_len) != 0 || sock_err != 0) {
                throw std::runtime_error("connect failed (SO_ERROR)");
            }
        }
        u_long blk = 0;
        ioctlsocket(sg.get(), static_cast<long>(FIONBIO), &blk);
        return sg.release();
    }
    if (connect(sg.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        throw std::runtime_error("connect failed");
    }
    return sg.release();
}

[[nodiscard]] inline bool send_all(SOCKET s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = static_cast<int>((std::min<size_t>)(len - sent, 0x40000000ULL));
        int n = send(s, reinterpret_cast<const char*>(data + sent), chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

[[nodiscard]] inline bool recv_exact(SOCKET s, uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        int chunk = static_cast<int>((std::min<size_t>)(len - got, 0x40000000ULL));
        int n = recv(s, reinterpret_cast<char*>(dst + got), chunk, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

[[nodiscard]] inline std::string http_get_local(uint16_t port, const std::string& path) {
    SocketGuard sg(connect_local(port, 50));
    DWORD tv = 1000;
    setsockopt(sg.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    std::string req = "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) +
                      "\r\nConnection: close\r\n\r\n";
    if (!send_all(sg.get(), reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
        throw std::runtime_error("HTTP send failed");
    }
    std::string raw;
    char buf[4096];
    size_t sep = std::string::npos;
    size_t scan_pos = 0;
    size_t content_len = std::string::npos;
    while (true) {
        int n = recv(sg.get(), buf, sizeof(buf), 0);
        if (n < 0) throw std::runtime_error("HTTP recv failed");
        if (n == 0) break;
        raw.append(buf, static_cast<size_t>(n));
        if (raw.size() > 64ULL * 1024 * 1024) {
            throw std::runtime_error("HTTP response too large");
        }
        if (sep == std::string::npos) {
            sep = raw.find("\r\n\r\n", scan_pos);
            if (sep == std::string::npos) {
                scan_pos = (raw.size() >= 3) ? (raw.size() - 3) : 0;
            } else {
                std::string hdr_lower = to_lower_ascii(raw.substr(0, sep));
                size_t line_end = hdr_lower.find("\r\n");
                std::string_view status_line = (line_end == std::string::npos)
                    ? std::string_view(hdr_lower)
                    : std::string_view(hdr_lower).substr(0, line_end);
                if (!status_line.starts_with("http/1.") || status_line.size() < 12) {
                    throw std::runtime_error("invalid HTTP status line");
                }
                size_t sp1 = status_line.find(' ');
                if (sp1 == std::string_view::npos) throw std::runtime_error("invalid HTTP status line");
                while (sp1 < status_line.size() && status_line[sp1] == ' ') ++sp1;
                int status_code = 0;
                auto [sp_ptr, sp_ec] = std::from_chars(
                    status_line.data() + sp1, status_line.data() + status_line.size(), status_code);
                if (sp_ec != std::errc{} || status_code < 200 || status_code >= 300) {
                    throw std::runtime_error("HTTP error status: " + std::to_string(status_code));
                }

                // Parse headers line by line
                size_t hpos = (line_end == std::string::npos) ? hdr_lower.size() : line_end + 2;
                while (hpos < hdr_lower.size()) {
                    size_t next_eol = hdr_lower.find("\r\n", hpos);
                    std::string_view line = (next_eol == std::string::npos)
                        ? std::string_view(hdr_lower).substr(hpos)
                        : std::string_view(hdr_lower).substr(hpos, next_eol - hpos);
                    if (line.starts_with("transfer-encoding:") &&
                        line.find("chunked") != std::string_view::npos) {
                        throw std::runtime_error("unsupported chunked transfer-encoding");
                    }
                    if (line.starts_with("content-length:")) {
                        std::string_view val = line.substr(15);
                        while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.remove_prefix(1);
                        while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.remove_suffix(1);
                        uint64_t parsed_cl = 0;
                        auto [cl_ptr, cl_ec] = std::from_chars(val.data(), val.data() + val.size(), parsed_cl);
                        if (cl_ec != std::errc{} || cl_ptr != val.data() + val.size() ||
                            parsed_cl > 64ULL * 1024 * 1024) {
                            throw std::runtime_error("invalid HTTP Content-Length");
                        }
                        content_len = static_cast<size_t>(parsed_cl);
                    }
                    if (next_eol == std::string::npos) break;
                    hpos = next_eol + 2;
                }
            }
        }
        if (sep != std::string::npos && content_len != std::string::npos &&
            raw.size() - (sep + 4) >= content_len) {
            break;
        }
    }
    if (sep == std::string::npos) throw std::runtime_error("invalid HTTP response");
    if (content_len != std::string::npos) {
        if (raw.size() - (sep + 4) < content_len) {
            throw std::runtime_error("truncated HTTP response body");
        }
        return raw.substr(sep + 4, content_len);
    }
    return raw.substr(sep + 4);
}

struct WsClient {
    SOCKET s = INVALID_SOCKET;
    std::vector<uint8_t> rx_buf;
    std::vector<uint8_t> tx_buf;
    size_t rx_off = 0;

    WsClient() = default;
    ~WsClient() { reset(); }
    WsClient(const WsClient&) = delete;
    WsClient& operator=(const WsClient&) = delete;
    WsClient(WsClient&& o) noexcept
        : s(std::exchange(o.s, INVALID_SOCKET)),
          rx_buf(std::move(o.rx_buf)),
          tx_buf(std::move(o.tx_buf)),
          rx_off(std::exchange(o.rx_off, 0)) {}
    WsClient& operator=(WsClient&& o) noexcept {
        if (this != &o) {
            reset();
            s = std::exchange(o.s, INVALID_SOCKET);
            rx_buf = std::move(o.rx_buf);
            tx_buf = std::move(o.tx_buf);
            rx_off = std::exchange(o.rx_off, 0);
        }
        return *this;
    }

    void reset() noexcept {
        if (s != INVALID_SOCKET) {
            closesocket(s);
            s = INVALID_SOCKET;
        }
        rx_buf.clear();
        rx_off = 0;
    }

    [[nodiscard]] bool read_exact_buffered(uint8_t* dst, size_t len) {
        size_t got = 0;
        if (rx_off < rx_buf.size()) {
            size_t avail = rx_buf.size() - rx_off;
            size_t take = (std::min)(avail, len);
            std::memcpy(dst, rx_buf.data() + rx_off, take);
            rx_off += take;
            got += take;
            if (rx_off == rx_buf.size()) {
                rx_buf.clear();
                rx_off = 0;
            }
        }
        if (got < len) {
            return recv_exact(s, dst + got, len - got);
        }
        return true;
    }

    [[nodiscard]] static WsClient connect_ws(const std::string& ws_url) {
        const std::string_view prefix = "ws://";
        if (!std::string_view(ws_url).starts_with(prefix)) {
            throw std::runtime_error("only ws:// supported for local CDP");
        }
        std::string_view rest = std::string_view(ws_url).substr(prefix.size());
        size_t slash = rest.find('/');
        std::string_view host_port = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
        std::string path = (slash == std::string_view::npos) ? "/" : std::string(rest.substr(slash));
        size_t colon = host_port.find(':');
        if (colon == std::string_view::npos) throw std::runtime_error("missing port in ws url");
        std::string_view host = host_port.substr(0, colon);
        if (host != "127.0.0.1" && host != "localhost") {
            throw std::runtime_error("refusing non-loopback ws host");
        }
        std::string_view port_sv = host_port.substr(colon + 1);
        uint32_t port_u = 0;
        auto [p_ptr, p_ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_u);
        if (p_ec != std::errc{} || p_ptr != port_sv.data() + port_sv.size() || port_u == 0 || port_u > 65535) {
            throw std::runtime_error("invalid port in ws url");
        }
        uint16_t port = static_cast<uint16_t>(port_u);

        SocketGuard sg(connect_local(port, 5000));
        BOOL nodelay = TRUE;
        setsockopt(sg.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
        int rcv_buf_sz = 262144;
        setsockopt(sg.get(), SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&rcv_buf_sz), sizeof(rcv_buf_sz));
        DWORD hs_tv = 10000;
        setsockopt(sg.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&hs_tv), sizeof(hs_tv));
        DWORD snd_tv = 15000;
        setsockopt(sg.get(), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&snd_tv), sizeof(snd_tv));

        uint8_t key_raw[16]{};
        if (BCryptGenRandom(nullptr, key_raw, sizeof(key_raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            throw std::runtime_error("BCryptGenRandom failed for Sec-WebSocket-Key");
        }
        std::string key = win::base64_encode(key_raw, sizeof(key_raw));
        std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + std::string(host_port) +
                          "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                          "\r\nSec-WebSocket-Version: 13\r\n\r\n";
        if (!send_all(sg.get(), reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
            throw std::runtime_error("ws handshake send failed");
        }

        std::string hdr;
        char chunk[2048];
        size_t hdr_end = std::string::npos;
        size_t scan_pos = 0;
        while (hdr_end == std::string::npos) {
            int n = recv(sg.get(), chunk, sizeof(chunk), 0);
            if (n <= 0) {
                throw std::runtime_error("ws handshake EOF");
            }
            hdr.append(chunk, static_cast<size_t>(n));
            hdr_end = hdr.find("\r\n\r\n", scan_pos);
            if (hdr_end == std::string::npos) {
                if (hdr.size() > 16384) {
                    throw std::runtime_error("ws handshake header too large");
                }
                scan_pos = (hdr.size() >= 3) ? (hdr.size() - 3) : 0;
            }
        }
        if (hdr_end > 16384) {
            throw std::runtime_error("ws handshake header too large");
        }

        // Validate HTTP/1.1 101 status line, Upgrade/Connection headers, and Sec-WebSocket-Accept
        std::string_view hdr_sv(hdr.data(), hdr_end);
        size_t crlf0 = hdr_sv.find("\r\n");
        std::string_view status_line = (crlf0 != std::string_view::npos) ? hdr_sv.substr(0, crlf0) : hdr_sv;
        if (!status_line.starts_with("HTTP/1.1 101") ||
            (status_line.size() > 12 && status_line[12] != ' ')) {
            std::string snippet(status_line.substr(0, (std::min)(status_line.size(), size_t(64))));
            throw std::runtime_error("ws upgrade failed: " + snippet);
        }

        std::string hdr_lower = to_lower_ascii(std::string(hdr_sv));
        bool has_upgrade = false;
        bool has_connection = false;
        std::string accept_val;
        size_t hpos = (crlf0 == std::string_view::npos) ? hdr_lower.size() : crlf0 + 2;
        while (hpos < hdr_lower.size()) {
            size_t next_eol = hdr_lower.find("\r\n", hpos);
            std::string_view line_l = (next_eol == std::string_view::npos)
                ? std::string_view(hdr_lower).substr(hpos)
                : std::string_view(hdr_lower).substr(hpos, next_eol - hpos);
            std::string_view line_orig = (next_eol == std::string_view::npos)
                ? hdr_sv.substr(hpos)
                : hdr_sv.substr(hpos, next_eol - hpos);
            auto trim_sv = [](std::string_view v) {
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
                return v;
            };
            if (line_l.starts_with("upgrade:") && trim_sv(line_l.substr(8)) == "websocket") {
                has_upgrade = true;
            } else if (line_l.starts_with("connection:")) {
                std::string_view conn_val = line_l.substr(11);
                size_t tok_start = 0;
                while (tok_start <= conn_val.size()) {
                    size_t comma = conn_val.find(',', tok_start);
                    std::string_view tok = (comma == std::string_view::npos)
                        ? conn_val.substr(tok_start)
                        : conn_val.substr(tok_start, comma - tok_start);
                    if (trim_sv(tok) == "upgrade") {
                        has_connection = true;
                        break;
                    }
                    if (comma == std::string_view::npos) break;
                    tok_start = comma + 1;
                }
            } else if (line_l.starts_with("sec-websocket-accept:")) {
                if (!accept_val.empty()) {
                    throw std::runtime_error("duplicate Sec-WebSocket-Accept header");
                }
                accept_val = std::string(trim_sv(line_orig.substr(21)));
            }
            if (next_eol == std::string_view::npos) break;
            hpos = next_eol + 2;
        }
        std::string accept_input = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        auto accept_sha1 = win::sha1_raw(
            reinterpret_cast<const uint8_t*>(accept_input.data()), accept_input.size());
        std::string expected_accept = win::base64_encode(accept_sha1.data(), accept_sha1.size());
        if (!has_upgrade || !has_connection || accept_val != expected_accept) {
            throw std::runtime_error("ws handshake validation failed");
        }

        DWORD no_tv = 0;
        setsockopt(sg.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&no_tv), sizeof(no_tv));

        WsClient client;
        client.s = sg.release();
        const size_t body_off = hdr_end + 4;
        if (body_off < hdr.size()) {
            client.rx_buf.assign(
                reinterpret_cast<const uint8_t*>(hdr.data() + body_off),
                reinterpret_cast<const uint8_t*>(hdr.data() + hdr.size()));
        }
        return client;
    }

    static void mask_bytes_inplace(uint8_t* dst, size_t len, const uint8_t mask[4]) noexcept {
        const uint8_t mask8[8] = {mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3]};
        uint64_t mask64 = 0;
        std::memcpy(&mask64, mask8, sizeof(mask64));
        size_t i = 0;
        for (; i + 8 <= len; i += 8) {
            uint64_t chunk = 0;
            std::memcpy(&chunk, dst + i, sizeof(chunk));
            chunk ^= mask64;
            std::memcpy(dst + i, &chunk, sizeof(chunk));
        }
        for (; i < len; ++i) {
            dst[i] = static_cast<uint8_t>(dst[i] ^ mask[i & 3]);
        }
    }

    static bool wsasend_two(SOCKET sock, const uint8_t* hdr, size_t hdr_len, uint8_t* body, size_t body_len) noexcept {
        WSABUF bufs[2];
        bufs[0].buf = const_cast<CHAR*>(reinterpret_cast<const char*>(hdr));
        bufs[0].len = static_cast<ULONG>(hdr_len);
        bufs[1].buf = reinterpret_cast<CHAR*>(body);
        bufs[1].len = static_cast<ULONG>(body_len);
        size_t idx = 0;
        while (idx < 2) {
            DWORD sent = 0;
            if (idx == 0 && bufs[0].len == 0) { ++idx; continue; }
            if (idx == 1 && bufs[1].len == 0) break;
            DWORD nbufs = static_cast<DWORD>(2 - idx);
            if (WSASend(sock, bufs + idx, nbufs, &sent, 0, nullptr, nullptr) == SOCKET_ERROR || sent == 0) {
                return false;
            }
            while (idx < 2 && sent > 0) {
                if (sent >= bufs[idx].len) {
                    sent -= bufs[idx].len;
                    bufs[idx].len = 0;
                    ++idx;
                } else {
                    bufs[idx].buf += sent;
                    bufs[idx].len -= sent;
                    sent = 0;
                }
            }
        }
        return true;
    }

    [[nodiscard]] bool send_frame_inplace(uint8_t opcode, uint8_t* data, size_t len) {
        // RFC 6455 §5.3: masking key MUST be chosen unpredictably per frame.
        uint8_t mask[4]{};
        if (BCryptGenRandom(nullptr, mask, sizeof(mask), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return false;
        }
        uint8_t hdr[14];
        size_t hdr_len = 0;
        hdr[hdr_len++] = static_cast<uint8_t>(0x80 | opcode);
        if (len < 126) {
            hdr[hdr_len++] = static_cast<uint8_t>(0x80 | len);
        } else if (len <= 65535) {
            hdr[hdr_len++] = 0x80 | 126;
            hdr[hdr_len++] = static_cast<uint8_t>((len >> 8) & 0xFF);
            hdr[hdr_len++] = static_cast<uint8_t>(len & 0xFF);
        } else {
            hdr[hdr_len++] = 0x80 | 127;
            uint64_t ulen = len;
            for (int shift = 56; shift >= 0; shift -= 8) {
                hdr[hdr_len++] = static_cast<uint8_t>((ulen >> shift) & 0xFF);
            }
        }
        std::memcpy(hdr + hdr_len, mask, 4);
        hdr_len += 4;
        if (len > 0) mask_bytes_inplace(data, len, mask);
        return wsasend_two(s, hdr, hdr_len, data, len);
    }

    [[nodiscard]] bool send_frame(uint8_t opcode, const uint8_t* data, size_t len) {
        tx_buf.assign(data, data + len);
        return send_frame_inplace(opcode, tx_buf.data(), tx_buf.size());
    }

    [[nodiscard]] bool send_text_inplace(std::string& text) {
        return send_frame_inplace(0x1, reinterpret_cast<uint8_t*>(text.data()), text.size());
    }

    [[nodiscard]] bool send_text(const std::string& text) {
        return send_frame(0x1, reinterpret_cast<const uint8_t*>(text.data()), text.size());
    }

    [[nodiscard]] bool read_message(std::string& out, bool& closed) {
        out.clear();
        closed = false;
        uint8_t first_op = 0;
        constexpr uint64_t MAX_MESSAGE = 256ULL * 1024 * 1024; // 256 MiB
        while (true) {
            uint8_t hdr[2];
            if (!read_exact_buffered(hdr, 2)) return false;
            // RFC 6455 §5.2: RSV1-3 must be 0 when no extensions are negotiated.
            if ((hdr[0] & 0x70) != 0) return false;
            bool fin = (hdr[0] & 0x80) != 0;
            uint8_t opcode = hdr[0] & 0x0F;
            bool masked = (hdr[1] & 0x80) != 0;
            // RFC 6455 §5.1: server-to-client frames MUST NOT be masked.
            if (masked) return false;
            uint64_t len = hdr[1] & 0x7F;
            if (len == 126) {
                uint8_t b[2];
                if (!read_exact_buffered(b, 2)) return false;
                len = (static_cast<uint64_t>(b[0]) << 8) | b[1];
            } else if (len == 127) {
                uint8_t b[8];
                if (!read_exact_buffered(b, 8)) return false;
                len = 0;
                for (int i = 0; i < 8; ++i) len = (len << 8) | b[i];
            }
            // RFC 6455 §5.5: control frames must not be fragmented and payload <= 125 bytes.
            if ((opcode & 0x08) != 0 && (!fin || len > 125)) return false;
            // Enforce cumulative message limit across all continuation frames.
            if (len > MAX_MESSAGE || len > MAX_MESSAGE - out.size()) return false;
            uint8_t mask[4]{};
            if (masked && !read_exact_buffered(mask, 4)) return false;
            // Receive directly into the output buffer instead of allocating a
            // temporary vector for every frame.
            const size_t base = out.size();
            out.resize(base + static_cast<size_t>(len));
            if (len > 0 &&
                !read_exact_buffered(reinterpret_cast<uint8_t*>(out.data() + base), static_cast<size_t>(len))) {
                out.resize(base);
                return false;
            }
            if (masked && len > 0) {
                uint8_t* payload = reinterpret_cast<uint8_t*>(out.data() + base);
                const size_t n = static_cast<size_t>(len);
                const uint8_t mask8[8] = {mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3]};
                uint64_t mask64 = 0;
                std::memcpy(&mask64, mask8, 8);
                size_t i = 0;
                for (; i + 8 <= n; i += 8) {
                    uint64_t w = 0;
                    std::memcpy(&w, payload + i, 8);
                    w ^= mask64;
                    std::memcpy(payload + i, &w, 8);
                }
                for (; i < n; ++i) payload[i] ^= mask[i & 3];
            }
            if (opcode == 0x8) {
                // RFC 6455 §5.5.1: echo close frame before closing connection.
                const size_t close_len = (len >= 2) ? 2 : 0;
                (void)send_frame(0x8, reinterpret_cast<const uint8_t*>(out.data() + base), close_len);
                out.resize(base);
                closed = true;
                return false;
            }
            if (opcode == 0x9) {
                if (!send_frame(0xA, reinterpret_cast<const uint8_t*>(out.data() + base), static_cast<size_t>(len))) {
                    out.resize(base);
                    return false;
                }
                out.resize(base);
                continue;
            }
            if (opcode == 0xA) {
                out.resize(base);
                continue;
            }
            if (opcode == 0) {
                if (first_op == 0) return false;
            } else {
                if (first_op != 0) return false;
                first_op = opcode;
            }
            if (fin) break;
        }
        if (first_op != 0x1) out.clear();
        return true;
    }
};

inline bool is_loopback_port_owned_by_pid(uint16_t port, DWORD expected_pid) noexcept {
    // Check IPv4 loopback listeners (127.0.0.1)
    {
        ULONG sz = 0;
#ifdef _MSC_VER
#pragma warning(suppress : 28020) // Size-probe call with nullptr buffer intentionally passes sz=0.
#endif
        if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == ERROR_INSUFFICIENT_BUFFER &&
            sz >= sizeof(MIB_TCPTABLE_OWNER_PID) && sz <= 16ULL * 1024 * 1024) {
            std::vector<uint8_t> buf(sz);
            if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR &&
                sz >= sizeof(DWORD)) {
                auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
                const size_t max_entries = (sz - sizeof(DWORD)) / sizeof(MIB_TCPROW_OWNER_PID);
                const size_t count = (std::min<size_t>)(tbl->dwNumEntries, max_entries);
                for (size_t i = 0; i < count; ++i) {
                    const auto& row = tbl->table[i];
                    uint16_t lport = ntohs(static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu));
                    if (lport == port && row.dwOwningPid == expected_pid) {
                        uint32_t addr = ntohl(row.dwLocalAddr);
                        if ((addr & 0xFF000000u) == 0x7F000000u || addr == 0) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    // Check IPv6 loopback listeners (::1)
    {
        ULONG sz = 0;
#ifdef _MSC_VER
#pragma warning(suppress : 28020) // Size-probe call with nullptr buffer intentionally passes sz=0.
#endif
        if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0) == ERROR_INSUFFICIENT_BUFFER &&
            sz >= sizeof(MIB_TCP6TABLE_OWNER_PID) && sz <= 16ULL * 1024 * 1024) {
            std::vector<uint8_t> buf(sz);
            if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR &&
                sz >= sizeof(DWORD)) {
                auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
                const size_t max_entries = (sz - sizeof(DWORD)) / sizeof(MIB_TCP6ROW_OWNER_PID);
                const size_t count = (std::min<size_t>)(tbl->dwNumEntries, max_entries);
                static constexpr uint8_t kLoopback6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
                static constexpr uint8_t kAny6[16] = {};
                for (size_t i = 0; i < count; ++i) {
                    const auto& row = tbl->table[i];
                    uint16_t lport = ntohs(static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu));
                    if (lport == port && row.dwOwningPid == expected_pid) {
                        if (std::memcmp(row.ucLocalAddr, kLoopback6, 16) == 0 ||
                            std::memcmp(row.ucLocalAddr, kAny6, 16) == 0) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    return false;
}

struct JobGuard {
    HANDLE h = nullptr;
    JobGuard() {
        h = CreateJobObjectW(nullptr, nullptr);
        if (h) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
            // Explicitly omit BREAKAWAY_OK and SILENT_BREAKAWAY_OK so children cannot escape.
            jeli.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            jeli.BasicLimitInformation.ActiveProcessLimit = 128;
            if (!SetInformationJobObject(h, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
                nt::NtClose(h);
                h = nullptr;
                return;
            }
        }
    }
    ~JobGuard() {
        if (h) nt::NtClose(h);
    }
    JobGuard(const JobGuard&) = delete;
    JobGuard& operator=(const JobGuard&) = delete;
    void assign(HANDLE proc, bool verbose = false) const {
        if (h && proc) {
            if (!AssignProcessToJobObject(h, proc) && verbose) {
                std::cerr << ansi::err(ansi::kBold) << ansi::err(ansi::kYellow)
                          << "[cdp] WARNING: " << ansi::err(ansi::kReset)
                          << "AssignProcessToJobObject failed (err="
                          << GetLastError() << "); process may outlive parent\n";
            }
        }
    }
};

[[nodiscard]] inline std::wstring quote_win_arg_w(std::wstring_view arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring_view::npos) {
        return std::wstring(arg);
    }
    std::wstring out;
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(ch);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

struct ProcThreadAttrGuard {
    std::vector<uint8_t> buf;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    bool initialized = false;

    bool init(DWORD count) {
        SIZE_T attr_size = 0;
        InitializeProcThreadAttributeList(nullptr, count, 0, &attr_size);
        if (attr_size == 0) return false;
        buf.resize(attr_size);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buf.data());
        initialized = (InitializeProcThreadAttributeList(list, count, 0, &attr_size) != 0);
        return initialized;
    }
    ~ProcThreadAttrGuard() {
        if (initialized && list) {
            DeleteProcThreadAttributeList(list);
        }
    }
    ProcThreadAttrGuard() = default;
    ProcThreadAttrGuard(const ProcThreadAttrGuard&) = delete;
    ProcThreadAttrGuard& operator=(const ProcThreadAttrGuard&) = delete;
};
inline std::string format_hex_u32(DWORD v) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11] = "0x00000000";
    for (int i = 0; i < 8; ++i) {
        buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xF];
    }
    return std::string(buf, 10);
}

inline void lockdown_after_browser_launch(bool verbose) {
    auto vlog = [&](std::string_view msg) {
        if (verbose) std::cerr << ansi::err(ansi::kYellow) << "[mitigation] " << ansi::err(ansi::kReset) << msg << "\n";
    };

    PROCESS_MITIGATION_CHILD_PROCESS_POLICY cpp{};
    cpp.NoChildProcessCreation = 1;
    if (!SetProcessMitigationPolicy(ProcessChildProcessPolicy, &cpp, sizeof(cpp))) {
        const DWORD err = GetLastError();
        if (err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_PARAMETER) {
            vlog("post-launch ProcessChildProcessPolicy failed (err=" + std::to_string(err) + ")");
        }
    }

    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY scdp{};
    scdp.DisallowWin32kSystemCalls = 1;
    scdp.DisallowFsctlSystemCalls = 1;
    if (!SetProcessMitigationPolicy(ProcessSystemCallDisablePolicy, &scdp, sizeof(scdp))) {
        scdp.DisallowFsctlSystemCalls = 0;
        if (!SetProcessMitigationPolicy(ProcessSystemCallDisablePolicy, &scdp, sizeof(scdp))) {
            const DWORD err = GetLastError();
            if (err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_PARAMETER) {
                vlog("post-launch ProcessSystemCallDisablePolicy failed (err=" + std::to_string(err) + ")");
            }
        }
    }
}

struct LaunchOptions {
    std::string route_pattern = "https://sarathi.parivahan.gov.in/*";
    std::vector<std::string> extra_routes;
    std::wstring browser_exe_override;
    std::vector<std::wstring> extra_browser_args;
    uint16_t debug_port = 0;
    DWORD cdp_timeout_ms = 15000;
    bool headless = false;
    bool no_defuser = false;
    bool no_console_forward = false;
    bool no_auto_navigate = false;
    bool dump_headers = false;
    bool insecure = false;
    bool expose_cmp = false;
    bool log_crypto = false;
    bool quiet = false;
    bool verbose = false;
    std::atomic<bool>* stop_flag = nullptr;
};

inline void launch_cdp_browser(
    const std::string& start_url,
    const std::string& version,
    const std::string& config_key,
    const std::string& browser_key,
    const std::wstring& profile_dir,
    const LaunchOptions& opts
) {
    auto vlog = [&](std::string_view msg) {
        if (opts.verbose && !opts.quiet) {
            std::string_view tag_col = ansi::kCyan;
            if (msg.starts_with("WARNING:")) tag_col = ansi::kYellow;
            else if (msg.starts_with("GET ") || msg.starts_with("POST ") || msg.starts_with("OPTIONS ")) tag_col = ansi::kBrightCyan;
            std::cerr << ansi::err(tag_col) << "[cdp] " << ansi::err(ansi::kReset) << msg << "\n";
        }
    };

    WsaGuard wsa;
    JobGuard job;
    std::wstring chrome = opts.browser_exe_override.empty()
        ? find_chrome_exe()
        : opts.browser_exe_override;
    {
        std::string bsig;
        if (!win::verify_browser_signer_w(chrome.c_str(), &bsig)) {
            if (opts.browser_exe_override.empty()) {
                throw std::runtime_error("browser Authenticode verification failed (" + bsig + ")");
            }
            vlog("WARNING: custom browser signature check failed (" + bsig + ")");
        } else {
            vlog("verified browser signature: " + bsig);
        }
    }
    create_directories_w(profile_dir);

    std::wstring active_port_path = seb::join_path_w(profile_dir, L"DevToolsActivePort");
    DeleteFileW(active_port_path.c_str());
    struct ActivePortCleanup {
        const std::wstring& path;
        ~ActivePortCleanup() { DeleteFileW(path.c_str()); }
    } active_port_cleanup{active_port_path};

    std::string clean_ver;
    for (char c : version) {
        if ((c >= '0' && c <= '9') || c == '.') clean_ver.push_back(c);
    }
    if (clean_ver.empty()) clean_ver = "3.10.0";
    std::string seb_short = clean_ver;
    int dots = 0;
    for (size_t i = 0; i < clean_ver.size(); ++i) {
        if (clean_ver[i] == '.' && ++dots == 3) {
            seb_short = clean_ver.substr(0, i);
            break;
        }
    }
    std::string user_agent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) SEB/" +
        seb_short + " (x64)";

    std::wstring cmdline = quote_win_arg_w(chrome);
    auto append_arg = [&](std::wstring_view arg) {
        cmdline.push_back(L' ');
        cmdline.append(quote_win_arg_w(arg));
    };
    append_arg(L"--user-data-dir=" + profile_dir);
    append_arg(L"--remote-debugging-port=" + std::to_wstring(opts.debug_port));
    append_arg(L"--user-agent=" + win::utf8_to_wide(user_agent));
    if (opts.headless) {
        append_arg(L"--headless=new");
    }
    for (const wchar_t* flag : {
             L"--disable-blink-features=AutomationControlled",
             L"--disable-infobars",
             L"--disable-background-networking",
             L"--disable-client-side-phishing-detection",
             L"--disable-default-apps",
             L"--disable-hang-monitor",
             L"--disable-popup-blocking",
             L"--disable-prompt-on-repost",
             L"--disable-sync",
             L"--metrics-recording-only",
             L"--password-store=basic",
             L"--use-mock-keychain",
             L"--no-first-run",
             L"--no-default-browser-check"}) {
        append_arg(flag);
    }
    for (const auto& extra : opts.extra_browser_args) {
        append_arg(extra);
    }
    append_arg(L"about:blank");

    // Apply safe child-process mitigations to Chrome/Edge via STARTUPINFOEXW
    // (heap termination, high-entropy ASLR, forced image relocation). Do not
    // enable ProhibitDynamicCode or MicrosoftSignedOnly on Chrome since V8
    // requires JIT and Chrome loads Google-signed binaries.
    STARTUPINFOEXW sie{};
    sie.StartupInfo.cb = sizeof(sie);
    DWORD64 child_mitigations =
        static_cast<DWORD64>(PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON) |
        static_cast<DWORD64>(PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON) |
        static_cast<DWORD64>(PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON) |
        static_cast<DWORD64>(PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON) |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON;
    ProcThreadAttrGuard attr_guard;
    const bool has_attrs = attr_guard.init(1) &&
        UpdateProcThreadAttribute(
            attr_guard.list, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            &child_mitigations, sizeof(child_mitigations), nullptr, nullptr);
    if (has_attrs) sie.lpAttributeList = attr_guard.list;

    PROCESS_INFORMATION pi{};
    DWORD create_flags = CREATE_SUSPENDED | (has_attrs ? EXTENDED_STARTUPINFO_PRESENT : 0);
    BOOL launched = CreateProcessW(
        chrome.c_str(), cmdline.data(), nullptr, nullptr, FALSE, create_flags,
        nullptr, nullptr, &sie.StartupInfo, &pi);
    if (!launched) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            "failed to launch browser (CreateProcessW err=" + std::to_string(err) +
            " / " + format_hex_u32(err) + ")");
    }
    nt::NtHandle proc_h(pi.hProcess);
    nt::NtHandle thread_h(pi.hThread);
    job.assign(proc_h.get(), opts.verbose && !opts.quiet);
    if (ResumeThread(thread_h.get()) == static_cast<DWORD>(-1)) {
        const DWORD err = GetLastError();
        TerminateProcess(proc_h.get(), 1);
        throw std::runtime_error(
            "failed to resume browser main thread (ResumeThread err=" + std::to_string(err) + ")");
    }
    vlog("launched browser pid=" + std::to_string(pi.dwProcessId) + " (bound to KILL_ON_JOB_CLOSE job)");
    if (!opts.quiet) {
        std::cerr << ansi::err(ansi::kBold) << ansi::err(ansi::kBrightGreen) << "[seb] " << ansi::err(ansi::kReset)
                  << "launched " << ansi::err(ansi::kCyan) << "pid=" << ansi::err(ansi::kReset) << pi.dwProcessId
                  << " " << ansi::err(ansi::kCyan) << "version=" << ansi::err(ansi::kReset) << seb_short
                  << " " << ansi::err(ansi::kCyan) << "url=" << ansi::err(ansi::kReset) << start_url
                  << " " << ansi::err(ansi::kCyan) << "browser=" << ansi::err(ansi::kReset) << win::wide_to_utf8(chrome) << "\n";
    }

    // Safe to lock down seb_keys.exe now: Chrome is already running and will not
    // inherit policies applied after CreateProcessW.
    lockdown_after_browser_launch(opts.verbose && !opts.quiet);

    const ULONGLONG start_tick = GetTickCount64();
    const DWORD timeout_ms = opts.cdp_timeout_ms ? opts.cdp_timeout_ms : 15000;
    uint16_t port = 0;
    std::string ws_url;
    char port_buf[512];
    while (GetTickCount64() - start_tick < timeout_ms) {
        if (opts.stop_flag && opts.stop_flag->load(std::memory_order_relaxed)) {
            TerminateProcess(proc_h.get(), 0);
            return;
        }
        if (WaitForSingleObject(proc_h.get(), 0) == WAIT_OBJECT_0) {
            DWORD exit_code = 0;
            GetExitCodeProcess(proc_h.get(), &exit_code);
            std::string hint;
            if (exit_code == 0) {
                hint = " (another Chrome instance may already hold this --user-data-dir)";
            } else if (exit_code == 0xC0000022UL) {
                hint = " (STATUS_ACCESS_DENIED - check Win32k/mitigation inheritance)";
            } else if (exit_code == 0xC0000428UL) {
                hint = " (STATUS_INVALID_IMAGE_HASH - check signature policy)";
            }
            throw std::runtime_error(
                "Chrome exited before writing DevToolsActivePort (exit_code=" +
                std::to_string(exit_code) + " / " + format_hex_u32(exit_code) + ")" + hint);
        }

        // Fast stack-buffered DevToolsActivePort read (no heap allocation per poll).
        HANDLE pf = CreateFileW(
            active_port_path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (pf != INVALID_HANDLE_VALUE) {
            nt::NtHandle pf_guard(pf);
            BY_HANDLE_FILE_INFORMATION pfi{};
            if (!GetFileInformationByHandle(pf_guard.get(), &pfi) ||
                (pfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                pfi.nNumberOfLinks != 1) {
                throw std::runtime_error("DevToolsActivePort failed reparse/hardlink verification");
            }
            DWORD got = 0;
            if (ReadFile(pf_guard.get(), port_buf, sizeof(port_buf), &got, nullptr) && got > 0) {
                std::string_view sv(port_buf, got);
                size_t nl1 = sv.find('\n');
                if (nl1 != std::string_view::npos) {
                    std::string_view p_line = sv.substr(0, nl1);
                    if (!p_line.empty() && p_line.back() == '\r') p_line.remove_suffix(1);
                    uint32_t parsed_port = 0;
                    auto [pp, ec] = std::from_chars(p_line.data(), p_line.data() + p_line.size(), parsed_port);
                    if (ec == std::errc{} && pp == p_line.data() + p_line.size() &&
                        parsed_port > 0 && parsed_port <= 65535) {
                        port = static_cast<uint16_t>(parsed_port);
                        std::string_view rest = sv.substr(nl1 + 1);
                        size_t nl2 = rest.find_first_of("\r\n");
                        std::string_view ws_path = (nl2 == std::string_view::npos) ? rest : rest.substr(0, nl2);
                        bool path_ok = !ws_path.empty() && ws_path.front() == '/' &&
                                       (ws_path.size() == 1 || ws_path[1] != '/');
                        for (unsigned char ch : ws_path) {
                            if (ch <= 0x20 || ch == 0x7F) { path_ok = false; break; }
                        }
                        if (path_ok) {
                            if (is_loopback_port_owned_by_pid(port, pi.dwProcessId)) {
                                ws_url = "ws://127.0.0.1:" + std::to_string(port) + std::string(ws_path);
                                break;
                            }
                            vlog("ignoring DevToolsActivePort port " + std::to_string(port) + " (not owned by child pid)");
                        }
                    }
                }
            }
        }
        const ULONGLONG elapsed = GetTickCount64() - start_tick;
        nt::nt_sleep_ms(elapsed < 500 ? 5 : (elapsed < 2000 ? 15 : 30));
    }

    if (ws_url.empty()) {
        TerminateProcess(proc_h.get(), 1);
        throw std::runtime_error(
            "timed out waiting for Chrome CDP DevToolsActivePort (browser still alive after " +
            std::to_string(timeout_ms) + "ms)");
    }

    vlog("chrome=" + win::wide_to_utf8(chrome) + " port=" + std::to_string(port));
    WsClient ws = WsClient::connect_ws(ws_url);
    vlog("connected ws=" + ws_url);
    win::GuardedSecretBuffer console_token_buf(32);
    {
        std::string tok_tmp = win::random_hex(16);
        std::memcpy(console_token_buf.data(), tok_tmp.data(), 32);
        win::wipe_string(tok_tmp);
    }
    std::string defuser_tag;
    std::string defuser_csp_hash;
    if (!opts.no_defuser) {
        std::string defuser_body = build_defuser_script_body(console_token_buf.as_string_view(), opts.expose_cmp, opts.log_crypto);
        defuser_tag = "<script>" + defuser_body + "</script>";
        auto raw_hash = win::sha256_raw(
            reinterpret_cast<const uint8_t*>(defuser_body.data()), defuser_body.size());
        defuser_csp_hash = "'sha256-" + win::base64_encode(raw_hash.data(), raw_hash.size()) + "'";
    }
    std::vector<std::string> allowed_origins;
    auto add_origin = [&](std::string_view u) {
        std::string org = extract_origin(u);
        if (org.empty()) return;
        for (const auto& existing : allowed_origins) {
            if (existing == org) return;
        }
        allowed_origins.push_back(std::move(org));
    };
    add_origin(start_url);
    add_origin(opts.route_pattern);
    for (const auto& er : opts.extra_routes) add_origin(er);
    uint64_t cmd_id = 1;
    std::string json_tx_buf;
    json_tx_buf.reserve(4096);

    auto send_raw_cdp = [&](std::string_view method, std::string_view params_json, std::string_view session_id = {}) -> uint64_t {
        const uint64_t id = cmd_id++;
        json_tx_buf.clear();
        json_tx_buf.append("{\"id\":", 6);
        char id_buf[32];
        auto [ip, iec] = std::to_chars(id_buf, id_buf + sizeof(id_buf), id);
        json_tx_buf.append(id_buf, static_cast<size_t>(ip - id_buf));
        json_tx_buf.append(",\"method\":", 10);
        json::append_escaped(json_tx_buf, method);
        json_tx_buf.append(",\"params\":", 10);
        json_tx_buf.append(params_json);
        if (!session_id.empty()) {
            json_tx_buf.append(",\"sessionId\":", 13);
            json::append_escaped(json_tx_buf, session_id);
        }
        json_tx_buf.push_back('}');
        if (!ws.send_text_inplace(json_tx_buf)) {
            throw std::runtime_error("CDP send_text failed for " + std::string(method));
        }
        return id;
    };

    auto send_cdp = [&](const std::string& method, json::JsonVal params, std::string_view session_id = {}) -> uint64_t {
        uint64_t id = cmd_id++;
        json::JsonObj obj;
        obj.reserve(session_id.empty() ? 3 : 4);
        obj.emplace_back("id", json::JsonVal(id));
        obj.emplace_back("method", json::JsonVal(method));
        obj.emplace_back("params", std::move(params));
        if (!session_id.empty()) obj.emplace_back("sessionId", std::string(session_id));
        json::stringify_reuse(json::JsonVal(std::move(obj)), json_tx_buf);
        if (!ws.send_text_inplace(json_tx_buf)) {
            throw std::runtime_error("CDP send_text failed for " + method);
        }
        return id;
    };

    auto send_continue_response = [&](std::string_view request_id, std::string_view session_id) {
        std::string params;
        params.reserve(request_id.size() + 20);
        params.append("{\"requestId\":", 13);
        json::append_escaped(params, request_id);
        params.push_back('}');
        send_raw_cdp("Fetch.continueResponse", params, session_id);
    };

    auto enable_page_hooks = [&](std::string_view session_id) {
        json::JsonArr patterns;
        auto add_route_patterns = [&](const std::string& pat) {
            json::JsonObj p1;
            p1.emplace_back("urlPattern", pat);
            p1.emplace_back("requestStage", "Request");
            patterns.emplace_back(std::move(p1));

            if (!opts.no_defuser) {
                json::JsonObj p2;
                p2.emplace_back("urlPattern", pat);
                p2.emplace_back("resourceType", "Document");
                p2.emplace_back("requestStage", "Response");
                patterns.emplace_back(std::move(p2));
            }
        };
        add_route_patterns(opts.route_pattern);
        for (const auto& er : opts.extra_routes) {
            add_route_patterns(er);
        }
        if (!opts.no_console_forward) {
            for (const auto& org : allowed_origins) {
                json::JsonObj p3;
                p3.emplace_back("urlPattern", org + "/__seb_console");
                p3.emplace_back("requestStage", "Request");
                patterns.emplace_back(std::move(p3));
            }
        }
        json::JsonObj fetch_params;
        fetch_params.emplace_back("patterns", std::move(patterns));
        send_cdp("Fetch.enable", json::JsonVal(std::move(fetch_params)), session_id);
        send_raw_cdp("Page.enable", "{}", session_id);
        if (opts.insecure) {
            send_raw_cdp("Security.setIgnoreCertificateErrors", "{\"ignore\":true}", session_id);
        }
        {
            json::JsonObj sp;
            sp.emplace_back("source", std::string(STEALTH_JS));
            send_cdp("Page.addScriptToEvaluateOnNewDocument", json::JsonVal(std::move(sp)), session_id);
        }
    };

    if (opts.insecure) {
        send_raw_cdp("Security.setIgnoreCertificateErrors", "{\"ignore\":true}");
        vlog("WARNING: --insecure enabled; TLS certificate errors will be ignored");
    }
    bool navigated = opts.no_auto_navigate;
    send_raw_cdp("Target.setAutoAttach", "{\"autoAttach\":true,\"waitForDebuggerOnStart\":false,\"flatten\":true}");
    vlog("enabled browser-level Target.setAutoAttach");

    struct TransparentStringHash {
        using is_transparent = void;
        size_t operator()(std::string_view sv) const noexcept { return std::hash<std::string_view>{}(sv); }
        size_t operator()(const std::string& s) const noexcept { return std::hash<std::string_view>{}(s); }
    };
    struct TransparentStringEqual {
        using is_transparent = void;
        bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
    };
    struct HeaderPair {
        std::array<char, 64> cfg{};
        std::array<char, 64> req{};
    };
    std::unordered_map<std::string, HeaderPair, TransparentStringHash, TransparentStringEqual> header_cache;
    header_cache.reserve(4096);
    struct PendingBody {
        std::string request_id;
        std::string session_id;
        int64_t status;
        size_t est_bytes = 0;
        std::vector<std::pair<std::string, std::string>> headers;
    };
    constexpr size_t kMaxPendingBodyBytes = 16ULL * 1024 * 1024;
    size_t pending_body_bytes = 0;
    std::unordered_map<uint64_t, PendingBody> pending_bodies;
    pending_bodies.reserve(64);
    std::string cached_csp_in;
    std::string cached_csp_out;
    std::string last_console_msg;
    uint32_t suppressed_console_dups = 0;
    std::string fast_params;
    fast_params.reserve(2048);

    std::string text;
    bool closed = false;
    while (ws.read_message(text, closed)) {
        if (opts.stop_flag && opts.stop_flag->load(std::memory_order_relaxed)) {
            vlog("interrupt received; closing CDP session");
            break;
        }
        if (text.empty()) continue;
        {
            std::string_view fp_sid, fp_rid, fp_method, fp_url;
            if (try_scan_simple_request_paused(text, fp_sid, fp_rid, fp_method, fp_url)) {
                size_t q_or_h = fp_url.find_first_of("?#");
                std::string_view fp_path = (q_or_h == std::string_view::npos) ? fp_url : fp_url.substr(0, q_or_h);
                if (plist::iequals(fp_method, "GET") && fp_path.ends_with("/favicon.ico")) {
                    fast_params.clear();
                    fast_params.append("{\"requestId\":", 13);
                    append_json_id_fast(fast_params, fp_rid);
                    fast_params.append(",\"responseCode\":204}", 20);
                    send_raw_cdp("Fetch.fulfillRequest", fast_params, fp_sid);
                    continue;
                }
                size_t hash_pos = fp_url.find('#');
                std::string_view clean_url = (hash_pos == std::string_view::npos) ? fp_url : fp_url.substr(0, hash_pos);
                std::string req_org = extract_origin(clean_url);
                bool org_allowed = allowed_origins.empty();
                for (const auto& org : allowed_origins) {
                    if (!req_org.empty() && req_org == org) { org_allowed = true; break; }
                }
                if (!org_allowed) {
                    fast_params.clear();
                    fast_params.append("{\"requestId\":", 13);
                    append_json_id_fast(fast_params, fp_rid);
                    fast_params.push_back('}');
                    send_raw_cdp("Fetch.continueRequest", fast_params, fp_sid);
                    continue;
                }
                HeaderPair pair{};
                auto it = header_cache.find(clean_url);
                if (it != header_cache.end()) {
                    pair = it->second;
                } else {
                    request_hash_into(clean_url, config_key, pair.cfg.data());
                    request_hash_into(clean_url, browser_key, pair.req.data());
                    if (header_cache.size() < 4096) header_cache.emplace(std::string(clean_url), pair);
                }
                // Only take the header-less override fast path when we don't need to preserve custom incoming headers.
                if (text.find("\"headers\":{}") != std::string_view::npos) {
                    if (opts.dump_headers && !opts.quiet) {
                        std::cerr << ansi::err(ansi::kBold) << ansi::err(ansi::kMagenta) << "[hdr] " << ansi::err(ansi::kReset)
                                  << ansi::err(ansi::kBrightCyan) << fp_method << ansi::err(ansi::kReset) << " " << clean_url << "\n"
                                  << "  " << ansi::err(ansi::kDim) << "X-SafeExamBrowser-ConfigKeyHash: " << ansi::err(ansi::kReset)
                                  << ansi::err(ansi::kGreen) << std::string_view(pair.cfg.data(), 64) << ansi::err(ansi::kReset) << "\n"
                                  << "  " << ansi::err(ansi::kDim) << "X-SafeExamBrowser-RequestHash:   " << ansi::err(ansi::kReset)
                                  << ansi::err(ansi::kGreen) << std::string_view(pair.req.data(), 64) << ansi::err(ansi::kReset) << "\n";
                    }
                    fast_params.clear();
                    fast_params.append("{\"requestId\":", 13);
                    append_json_id_fast(fast_params, fp_rid);
                    fast_params.append(",\"headers\":[{\"name\":\"X-SafeExamBrowser-ConfigKeyHash\",\"value\":\"");
                    fast_params.append(pair.cfg.data(), 64);
                    fast_params.append("\"},{\"name\":\"X-SafeExamBrowser-RequestHash\",\"value\":\"");
                    fast_params.append(pair.req.data(), 64);
                    fast_params.append("\"}]}");
                    if (opts.verbose) vlog(std::string(fp_method) + " " + std::string(clean_url));
                    send_raw_cdp("Fetch.continueRequest", fast_params, fp_sid);
                    continue;
                }
            }
        }
        json::JsonVal msg;
        try { msg = json::parse(text); } catch (...) { continue; }

        if (const auto* id_val = msg.get("id")) {
            uint64_t id = 0;
            if (id_val->get_u64(id)) {
                auto it = pending_bodies.find(id);
                if (it != pending_bodies.end()) {
                    PendingBody pb = std::move(it->second);
                    pending_body_bytes -= (std::min)(pending_body_bytes, pb.est_bytes);
                    pending_bodies.erase(it);

                    if (msg.get("error")) {
                        send_continue_response(pb.request_id, pb.session_id);
                        continue;
                    }

                    const auto* res = msg.get("result");
                    std::string body_str;
                    bool b64 = false;
                    if (res) {
                        if (const auto* b = res->get("body"); b && b->as_str()) body_str = *b->as_str();
                        if (const auto* f = res->get("base64Encoded"); f && f->as_bool()) b64 = *f->as_bool();
                    }
                    std::string html;
                    std::string body_b64;
                    try {
                        if (b64) {
                            auto decoded = win::base64_decode(body_str);
                            html.assign(reinterpret_cast<const char*>(decoded.data()), decoded.size());
                        } else {
                            html = std::move(body_str);
                        }
                        std::string modified = inject_defuser_html(html, defuser_tag);
                        if (opts.verbose) {
                            vlog("injected DEFUSER_JS (" + std::to_string(html.size()) + " -> " +
                                 std::to_string(modified.size()) + " bytes)");
                        }
                        body_b64 = win::base64_encode(
                            reinterpret_cast<const uint8_t*>(modified.data()), modified.size());
                    } catch (...) {
                        send_continue_response(pb.request_id, pb.session_id);
                        continue;
                    }

                    json::JsonArr resp_headers;
                    resp_headers.reserve(pb.headers.size());
                    for (const auto& [k, v] : pb.headers) {
                        if (plist::iequals(k, "content-encoding") ||
                            plist::iequals(k, "content-length") ||
                            plist::iequals(k, "transfer-encoding")) {
                            continue;
                        }
                        json::JsonObj h;
                        h.reserve(2);
                        h.emplace_back("name", k);
                        if (plist::iequals(k, "content-security-policy")) {
                            if (v == cached_csp_in && !cached_csp_in.empty()) {
                                h.emplace_back("value", cached_csp_out);
                            } else {
                                cached_csp_in = v;
                                cached_csp_out = add_csp_script_hash(v, defuser_csp_hash);
                                h.emplace_back("value", cached_csp_out);
                            }
                        } else {
                            h.emplace_back("value", v);
                        }
                        resp_headers.emplace_back(std::move(h));
                    }

                    json::JsonObj fp;
                    fp.emplace_back("requestId", pb.request_id);
                    fp.emplace_back("responseCode", pb.status);
                    fp.emplace_back("responseHeaders", std::move(resp_headers));
                    fp.emplace_back("body", std::move(body_b64));
                    send_cdp("Fetch.fulfillRequest", json::JsonVal(std::move(fp)), pb.session_id);
                }
            }
            continue;
        }

        std::string_view session_id;
        if (const auto* sid_v = msg.get("sessionId"); sid_v && sid_v->as_str()) {
            session_id = *sid_v->as_str();
        }

        const auto* method = msg.get("method");
        if (!method || !method->as_str()) continue;
        if (*method->as_str() == "Target.attachedToTarget") {
            const auto* params = msg.get("params");
            if (params) {
                const auto* child_sid = params->get("sessionId");
                const auto* ti = params->get("targetInfo");
                const auto* typ = ti ? ti->get("type") : nullptr;
                if (child_sid && child_sid->as_str() && typ && typ->as_str() && *typ->as_str() == "page") {
                    if (opts.verbose) vlog("attached popup/tab sessionId=" + *child_sid->as_str());
                    enable_page_hooks(*child_sid->as_str());
                    if (!navigated) {
                        navigated = true;
                        json::JsonObj nav_params;
                        nav_params.emplace_back("url", start_url);
                        send_cdp("Page.navigate", json::JsonVal(std::move(nav_params)), *child_sid->as_str());
                        vlog("navigating to " + start_url);
                    }
                }
            }
            continue;
        }
        if (*method->as_str() == "Target.detachedFromTarget") {
            if (const auto* params = msg.get("params")) {
                if (const auto* detached = params->get("sessionId"); detached && detached->as_str()) {
                    const std::string& dsid = *detached->as_str();
                    for (auto it = pending_bodies.begin(); it != pending_bodies.end(); ) {
                        if (it->second.session_id == dsid) {
                            pending_body_bytes -= (std::min)(pending_body_bytes, it->second.est_bytes);
                            it = pending_bodies.erase(it);
                        } else {
                            ++it;
                        }
                    }
                }
            }
            continue;
        }
        if (*method->as_str() != "Fetch.requestPaused") continue;
        const auto* params = msg.get("params");
        if (!params) continue;
        const auto* req_id_v = params->get("requestId");
        if (!req_id_v || !req_id_v->as_str()) continue;
        std::string_view request_id = *req_id_v->as_str();

        if (const auto* status_v = params->get("responseStatusCode")) {
            int64_t status = 200;
            status_v->get_i64(status);
            if (opts.no_defuser || status < 200 || status == 204 || status == 205 || (status >= 300 && status < 400)) {
                send_continue_response(request_id, session_id);
                continue;
            }
            std::vector<std::pair<std::string, std::string>> headers;
            size_t est_bytes = request_id.size() + session_id.size();
            bool is_html = false;
            if (const auto* arr = params->get("responseHeaders"); arr && arr->as_arr()) {
                headers.reserve(arr->as_arr()->size());
                for (const auto& h : *arr->as_arr()) {
                    const auto* n_v = h.get("name");
                    const auto* v_v = h.get("value");
                    std::string_view name = (n_v && n_v->as_str()) ? std::string_view(*n_v->as_str()) : std::string_view{};
                    std::string_view val = (v_v && v_v->as_str()) ? std::string_view(*v_v->as_str()) : std::string_view{};
                    if (plist::iequals(name, "content-type") &&
                        (find_ci_ascii(val, "text/html") != std::string_view::npos ||
                         find_ci_ascii(val, "application/xhtml+xml") != std::string_view::npos)) {
                        is_html = true;
                    }
                    est_bytes += name.size() + val.size() + 16;
                    headers.emplace_back(std::string(name), std::string(val));
                }
            }
            if (is_html && pending_bodies.size() < 256 &&
                est_bytes <= kMaxPendingBodyBytes &&
                pending_body_bytes <= kMaxPendingBodyBytes - est_bytes) {
                json::JsonObj gp;
                gp.emplace_back("requestId", std::string(request_id));
                uint64_t bid = send_cdp("Fetch.getResponseBody", json::JsonVal(std::move(gp)), session_id);
                pending_body_bytes += est_bytes;
                pending_bodies.emplace(bid, PendingBody{std::string(request_id), std::string(session_id), status, est_bytes, std::move(headers)});
            } else {
                send_continue_response(request_id, session_id);
            }
            continue;
        }

        const auto* req = params->get("request");
        if (!req) continue;
        const auto* rm_v = req->get("method");
        const auto* ru_v = req->get("url");
        std::string_view req_method = (rm_v && rm_v->as_str()) ? std::string_view(*rm_v->as_str()) : std::string_view("GET");
        std::string_view req_url = (ru_v && ru_v->as_str()) ? std::string_view(*ru_v->as_str()) : std::string_view{};

        size_t q_or_h = req_url.find_first_of("?#");
        std::string_view req_url_path = (q_or_h == std::string_view::npos)
            ? req_url
            : req_url.substr(0, q_or_h);
        if (!opts.no_console_forward && plist::iequals(req_method, "POST") && req_url_path.ends_with("/__seb_console")) {
            static ULONGLONG rate_window_start = 0;
            static uint32_t rate_count = 0;
            std::string req_origin = extract_origin(req_url);
            bool origin_ok = false;
            for (const auto& org : allowed_origins) {
                if (req_origin == org) { origin_ok = true; break; }
            }
            bool hdr_tok_ok = false;
            bool ctype_ok = false;
            bool sfs_ok = true;
            if (const auto* hdrs = req->get("headers"); hdrs && hdrs->as_obj()) {
                for (const auto& [k, v] : *hdrs->as_obj()) {
                    if (!v.as_str()) continue;
                    if (plist::iequals(k, "x-seb-console-token")) {
                        hdr_tok_ok = win::const_time_eq(*v.as_str(), console_token_buf.as_string_view());
                    } else if (plist::iequals(k, "content-type")) {
                        ctype_ok = (find_ci_ascii(*v.as_str(), "application/json") != std::string_view::npos);
                    } else if (plist::iequals(k, "sec-fetch-site")) {
                        sfs_ok = plist::iequals(*v.as_str(), "same-origin");
                    }
                }
            }
            ULONGLONG now_tick = GetTickCount64();
            if (now_tick - rate_window_start >= 1000) {
                rate_window_start = now_tick;
                rate_count = 0;
            }
            if (origin_ok && hdr_tok_ok && ctype_ok && sfs_ok && rate_count < 60) {
                if (const auto* pd = req->get("postData"); pd && pd->as_str() && pd->as_str()->size() <= 8192) {
                    try {
                        auto body_json = json::parse(*pd->as_str());
                        const auto* lvl_v = body_json.get("level");
                        const auto* txt_v = body_json.get("text");
                        std::string_view lvl = (lvl_v && lvl_v->as_str() && is_allowed_console_level(*lvl_v->as_str()))
                            ? std::string_view(*lvl_v->as_str())
                            : std::string_view("log");
                        if (txt_v && txt_v->as_str() && !txt_v->as_str()->empty() && !opts.quiet) {
                            std::string sanitized = sanitize_log_text(*txt_v->as_str());
                            if (sanitized == last_console_msg) {
                                ++suppressed_console_dups;
                            } else {
                                if (suppressed_console_dups > 0) {
                                    std::cerr << ansi::err(ansi::kBrightBlack)
                                              << "[browser] (repeated " << suppressed_console_dups << " more times)"
                                              << ansi::err(ansi::kReset) << "\n";
                                    suppressed_console_dups = 0;
                                }
                                last_console_msg = sanitized;
                                ++rate_count;
                                std::string_view lcol = ansi::kBrightBlack;
                                if (lvl == "error") lcol = ansi::kBrightRed;
                                else if (lvl == "warn") lcol = ansi::kYellow;
                                else if (lvl == "info") lcol = ansi::kCyan;
                                else if (lvl == "debug") lcol = ansi::kBlue;
                                std::cerr << ansi::err(lcol) << "[browser:" << lvl << "] "
                                          << ansi::err(ansi::kReset)
                                          << sanitized << "\n" << std::flush;
                            }
                        }
                    } catch (...) {}
                }
            }
            fast_params.clear();
            fast_params.append("{\"requestId\":", 13);
            json::append_escaped(fast_params, request_id);
            fast_params.append(",\"responseCode\":204}", 20);
            send_raw_cdp("Fetch.fulfillRequest", fast_params, session_id);
            continue;
        }

        if (plist::iequals(req_method, "GET") && req_url_path.ends_with("/favicon.ico")) {
            fast_params.clear();
            fast_params.append("{\"requestId\":", 13);
            json::append_escaped(fast_params, request_id);
            fast_params.append(",\"responseCode\":204}", 20);
            send_raw_cdp("Fetch.fulfillRequest", fast_params, session_id);
            continue;
        }

        if (plist::iequals(req_method, "OPTIONS")) {
            if (opts.verbose) vlog("OPTIONS 204 " + std::string(req_url));
            std::string req_url_org = extract_origin(req_url);
            bool req_org_allowed = false;
            for (const auto& org : allowed_origins) {
                if (!req_url_org.empty() && req_url_org == org) {
                    req_org_allowed = true;
                    break;
                }
            }
            std::string matched_origin;
            if (req_org_allowed) {
                if (const auto* hdrs = req->get("headers"); hdrs && hdrs->as_obj()) {
                    for (const auto& [k, v] : *hdrs->as_obj()) {
                        if (plist::iequals(k, "origin") && v.as_str()) {
                            std::string candidate = extract_origin(*v.as_str());
                            for (const auto& org : allowed_origins) {
                                if (!candidate.empty() && candidate == org) {
                                    matched_origin = org;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            json::JsonArr rh;
            rh.reserve(5);
            auto add_h = [&](const char* n, const std::string& val) {
                json::JsonObj o;
                o.reserve(2);
                o.emplace_back("name", n);
                o.emplace_back("value", val);
                rh.emplace_back(std::move(o));
            };
            if (!matched_origin.empty()) {
                add_h("Access-Control-Allow-Origin", matched_origin);
                add_h("Access-Control-Allow-Credentials", "true");
                add_h("Vary", "Origin");
            }
            add_h("Access-Control-Allow-Headers", "Content-Type, Authorization, X-SafeExamBrowser-ConfigKeyHash, X-SafeExamBrowser-RequestHash");
            add_h("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");

            json::JsonObj fp;
            fp.reserve(3);
            fp.emplace_back("requestId", std::string(request_id));
            fp.emplace_back("responseCode", int64_t(204));
            fp.emplace_back("responseHeaders", std::move(rh));
            send_cdp("Fetch.fulfillRequest", json::JsonVal(std::move(fp)), session_id);
            continue;
        }

        size_t hash_pos = req_url.find('#');
        std::string_view clean_url = (hash_pos == std::string_view::npos) ? req_url : req_url.substr(0, hash_pos);
        {
            std::string req_org = extract_origin(clean_url);
            bool org_allowed = allowed_origins.empty();
            for (const auto& org : allowed_origins) {
                if (!req_org.empty() && req_org == org) {
                    org_allowed = true;
                    break;
                }
            }
            if (!org_allowed) {
                fast_params.clear();
                fast_params.append("{\"requestId\":", 13);
                json::append_escaped(fast_params, request_id);
                fast_params.push_back('}');
                send_raw_cdp("Fetch.continueRequest", fast_params, session_id);
                continue;
            }
        }
        HeaderPair pair{};
        auto it = header_cache.find(clean_url);
        if (it != header_cache.end()) {
            pair = it->second;
        } else {
            request_hash_into(clean_url, config_key, pair.cfg.data());
            request_hash_into(clean_url, browser_key, pair.req.data());
            if (header_cache.size() < 4096) {
                header_cache.emplace(std::string(clean_url), pair);
            }
        }

        if (opts.dump_headers && !opts.quiet) {
            std::cerr << ansi::err(ansi::kBold) << ansi::err(ansi::kMagenta) << "[hdr] " << ansi::err(ansi::kReset)
                      << ansi::err(ansi::kBrightCyan) << req_method << ansi::err(ansi::kReset) << " " << clean_url << "\n"
                      << "  " << ansi::err(ansi::kDim) << "X-SafeExamBrowser-ConfigKeyHash: " << ansi::err(ansi::kReset)
                      << ansi::err(ansi::kGreen) << std::string_view(pair.cfg.data(), 64) << ansi::err(ansi::kReset) << "\n"
                      << "  " << ansi::err(ansi::kDim) << "X-SafeExamBrowser-RequestHash:   " << ansi::err(ansi::kReset)
                      << ansi::err(ansi::kGreen) << std::string_view(pair.req.data(), 64) << ansi::err(ansi::kReset) << "\n";
        }

        // Direct JSON serialization for Fetch.continueRequest (zero JsonObj/JsonArr allocations).
        fast_params.clear();
        fast_params.append("{\"requestId\":", 13);
        json::append_escaped(fast_params, request_id);
        fast_params.append(",\"headers\":[", 12);
        bool first_hdr = true;
        if (const auto* hdrs = req->get("headers"); hdrs && hdrs->as_obj()) {
            for (const auto& [k, v] : *hdrs->as_obj()) {
                if (plist::iequals(k, "X-SafeExamBrowser-ConfigKeyHash") ||
                    plist::iequals(k, "X-SafeExamBrowser-RequestHash")) {
                    continue;
                }
                if (v.as_str()) {
                    if (!first_hdr) fast_params.push_back(',');
                    first_hdr = false;
                    fast_params.append("{\"name\":", 8);
                    json::append_escaped(fast_params, k);
                    fast_params.append(",\"value\":", 9);
                    json::append_escaped(fast_params, *v.as_str());
                    fast_params.push_back('}');
                }
            }
        }
        if (!first_hdr) fast_params.push_back(',');
        fast_params.append("{\"name\":\"X-SafeExamBrowser-ConfigKeyHash\",\"value\":\"", 51);
        fast_params.append(pair.cfg.data(), 64);
        fast_params.append("\"},{\"name\":\"X-SafeExamBrowser-RequestHash\",\"value\":\"", 52);
        fast_params.append(pair.req.data(), 64);
        fast_params.append("\"}]}", 4);

        if (opts.verbose) vlog(std::string(req_method) + " " + std::string(clean_url));
        send_raw_cdp("Fetch.continueRequest", fast_params, session_id);
    }

    if (opts.stop_flag && opts.stop_flag->load(std::memory_order_relaxed)) {
        TerminateProcess(proc_h.get(), 0);
    } else {
        if (suppressed_console_dups > 0 && !opts.quiet) {
        std::cerr << ansi::err(ansi::kBrightBlack)
                  << "[browser] (repeated " << suppressed_console_dups << " more times)"
                  << ansi::err(ansi::kReset) << "\n";
    }
    if (opts.stop_flag && opts.stop_flag->load(std::memory_order_relaxed)) {
        try { send_raw_cdp("Browser.close", "{}"); } catch (...) {}
        if (WaitForSingleObject(proc_h.get(), 500) == WAIT_TIMEOUT) {
            TerminateProcess(proc_h.get(), 0);
        }
    } else {
        WaitForSingleObject(proc_h.get(), INFINITE);
    }
    }
}

inline void launch_cdp_browser(
    const std::string& start_url,
    const std::string& version,
    const std::string& config_key,
    const std::string& browser_key,
    const std::wstring& profile_dir,
    const std::string& route_pattern = "https://sarathi.parivahan.gov.in/*",
    bool verbose = false
) {
    LaunchOptions opts;
    opts.route_pattern = route_pattern;
    opts.verbose = verbose;
    launch_cdp_browser(start_url, version, config_key, browser_key, profile_dir, opts);
}

} // namespace seb::cdp
