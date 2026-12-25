#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include "ansi.hpp"
#include "cdp_js.hpp"
#include "cdp_ws.hpp"
#include "cdp_proc.hpp"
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
