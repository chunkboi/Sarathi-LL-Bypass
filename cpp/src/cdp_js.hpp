#pragma once

#include "json.hpp"
#include "win_nt.hpp"
#include "plist.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace seb::cdp {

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


} // namespace seb::cdp
