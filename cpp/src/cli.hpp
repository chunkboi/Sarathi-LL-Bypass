#pragma once

#include "ansi.hpp"
#include "cdp.hpp"
#include "fs_secure.hpp"
#include "hardening.hpp"
#include "json.hpp"
#include "seb.hpp"
#include "win_crypto.hpp"

#include <atomic>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

inline constexpr const char* APP_VERSION = "2.1.0";

inline constexpr const char* USAGE =
    "usage: seb_keys [<seb>] [options]\n"
    "\n"
    "Core options:\n"
    "  --root <path>            Override SEB installation root directory\n"
    "  --no-cache               Disable reading and writing the tree cache\n"
    "  --verify-cache           Force SHA-256 check of cached tree blob on hit\n"
    "  --cache-path <path>      Custom cache JSON path\n"
    "  --clear-cache            Remove cache file (standalone or before run)\n"
    "\n"
    "Output options:\n"
    "  --format <fmt>           Output format: kv|json|env|ps|cmd|plain (default: kv)\n"
    "  --json                   Shorthand for --format json\n"
    "  --key-only <which>       Print only 'config' or 'browser' key (no prefix)\n"
    "  --output, -o <path>      Write stdout output atomically to a file\n"
    "  --info                   Print parsed .seb metadata without launching\n"
    "  --dump-xml               Output decrypted/decompressed plist XML\n"
    "  --request-hash <url>     Print SEB config/request header hashes for <url>\n"
    "  --timing                 Print phase timing breakdown to stderr\n"
    "  --no-color               Disable ANSI colors in terminal output\n"
    "  -q, --quiet              Suppress informational stderr output\n"
    "  -v, --verbose            Enable detailed diagnostics\n"
    "\n"
    "Browser / CDP options (--launch):\n"
    "  --launch                 Launch Chrome/Edge with CDP SEB header proxy\n"
    "  --url <url>              Override startURL from .seb\n"
    "  --route <pattern>        Intercept URL pattern (repeatable)\n"
    "  --browser <path>         Explicit Chrome/Edge executable path\n"
    "  --profile-dir <path>     Custom browser profile directory\n"
    "  --browser-arg <arg>      Pass extra argument to browser (repeatable)\n"
    "  --port <n>               Fixed CDP remote debugging port (default: 0)\n"
    "  --cdp-timeout <ms>       CDP startup timeout in ms (default: 15000)\n"
    "  --headless               Launch browser with --headless=new\n"
    "  --no-defuser             Skip HTML DEFUSER_JS injection\n"
    "  --no-console-forward     Disable forwarding browser console to stderr\n"
    "  --no-auto-navigate       Stay on about:blank after attaching CDP\n"
    "  --dump-headers           Log injected SEB headers for intercepted requests\n"
    "  --insecure               Allow TLS certificate errors in browser (opt-in)\n"
    "  --expose-cmp             Expose captured Angular component on window.__cmp\n"
    "  --log-crypto             Log WebCrypto PBKDF2/JSON sizes (opt-in)\n"
    "  --allow-unsigned-seb         Skip Authenticode check on SEB binaries\n"
    "  --allow-unsafe-browser-args  Allow restricted Chrome flags in --browser-arg\n"
#ifndef NDEBUG
    "  --no-mitigations             Disable process hardening mitigations (debug build)\n"
#endif
    "\n"
    "Diagnostics:\n"
    "  --check-env, --doctor    Inspect SEB install, browser, cache, and mitigations\n"
    "  --cache-info             Inspect cache file metadata and integrity\n"
    "  -V, --version            Show version and build information\n"
    "  -h, --help               Show this help message\n";

static std::atomic<bool> g_stop_requested{false};

static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) noexcept {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        g_stop_requested.store(true, std::memory_order_relaxed);
        return TRUE;
    }
    return FALSE;
}

static int print_usage_err(std::string_view msg) {
    std::cerr << seb::ansi::err(seb::ansi::kBold) << seb::ansi::err(seb::ansi::kBrightRed)
              << "error: " << seb::ansi::err(seb::ansi::kReset) << msg << "\n";
    if (msg.find("Could not locate SEB") != std::string_view::npos ||
               msg.find("SafeExamBrowser.exe") != std::string_view::npos ||
               msg.find("seb_x64.dll") != std::string_view::npos) {
        std::cerr << seb::ansi::err(seb::ansi::kYellow) << "hint: " << seb::ansi::err(seb::ansi::kReset)
                  << "specify the installation folder with --root <path>\n";
    } else if (msg.find("cache") != std::string_view::npos) {
        std::cerr << seb::ansi::err(seb::ansi::kYellow) << "hint: " << seb::ansi::err(seb::ansi::kReset)
                  << "run with --clear-cache or --no-cache to bypass cached data\n";
    }
    std::cerr << seb::ansi::err(seb::ansi::kBrightBlack) << "try: seb_keys --help"
              << seb::ansi::err(seb::ansi::kReset) << "\n";
    return 2;
}

static bool emit_output(const std::string& content, const std::optional<std::wstring>& output_path, PSID user_sid) {
    if (!output_path.has_value()) {
        std::cout << content << std::flush;
        return true;
    }
    return write_file_atomic_user_only_w(*output_path, content.data(), content.size(), user_sid);
}

static int run_cache_info(const std::wstring& cache_path, bool json_out, const std::optional<std::wstring>& output_path, PSID user_sid) {
    DWORD attrs = GetFileAttributesW(cache_path.c_str());
    const bool exists = (attrs != INVALID_FILE_ATTRIBUTES &&
                         (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                         (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0);
    if (!exists) {
        if (json_out) {
            std::string s = "{\"exists\":false,\"path\":" + seb::json::stringify(seb::json::JsonVal(seb::win::wide_to_utf8(cache_path))) + "}\n";
            return emit_output(s, output_path, user_sid) ? 0 : 1;
        }
        std::string s = "cache: missing (" + seb::win::wide_to_utf8(cache_path) + ")\n";
        return emit_output(s, output_path, user_sid) ? 0 : 1;
    }
    try {
        auto bytes = seb::nt::nt_read_file_bytes_w(cache_path.c_str(), 16ULL * 1024 * 1024);
        auto doc = seb::json::parse(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
        const auto* v_root = doc.get("root");
        const auto* v_ver = doc.get("seb_version");
        const auto* v_salt = doc.get("integrity_salt");
        const auto* v_tree = doc.get("prefix_b64");
        if (!v_tree) v_tree = doc.get("tree_b64");
        const auto* v_hash = doc.get("tree_sha256");
        const auto* last = doc.get("last_seb");
        bool tree_valid = false;
        size_t tree_bytes = 0;
        if (v_tree && v_tree->as_str() && v_hash && v_hash->as_str()) {
            auto decoded = seb::win::base64_decode(*v_tree->as_str());
            tree_bytes = decoded.size();
            tree_valid = !decoded.empty() &&
                seb::win::sha256_hex(decoded.data(), decoded.size()) == *v_hash->as_str();
        }
        std::string out;
        if (json_out) {
            seb::json::JsonObj o;
            o.emplace_back("exists", true);
            o.emplace_back("path", seb::win::wide_to_utf8(cache_path));
            o.emplace_back("fileBytes", static_cast<uint64_t>(bytes.size()));
            o.emplace_back("root", (v_root && v_root->as_str()) ? *v_root->as_str() : "");
            o.emplace_back("sebVersion", (v_ver && v_ver->as_str()) ? *v_ver->as_str() : "");
            o.emplace_back("integritySaltPresent", v_salt && v_salt->as_str() && v_salt->as_str()->size() == 40);
            o.emplace_back("treeBytes", static_cast<uint64_t>(tree_bytes));
            o.emplace_back("treeValid", tree_valid);
            if (last && last->get("path") && last->get("path")->as_str()) {
                o.emplace_back("lastSeb", *last->get("path")->as_str());
            }
            out = seb::json::stringify(seb::json::JsonVal(std::move(o))) + "\n";
        } else {
            out += "cache:   " + seb::win::wide_to_utf8(cache_path) + "\n";
            out += "bytes:   " + std::to_string(bytes.size()) + "\n";
            out += "root:    " + ((v_root && v_root->as_str()) ? *v_root->as_str() : "<missing>") + "\n";
            out += "version: " + ((v_ver && v_ver->as_str()) ? *v_ver->as_str() : "<missing>") + "\n";
            out += "tree:    " + std::to_string(tree_bytes) + " bytes (" + (tree_valid ? "VALID" : "INVALID") + ")\n";
            if (last && last->get("path") && last->get("path")->as_str()) {
                out += "lastSeb: " + *last->get("path")->as_str() + "\n";
            }
        }
        return emit_output(out, output_path, user_sid) ? 0 : 1;
    } catch (const std::exception& ex) {
        std::cerr << "error: failed to read cache: " << ex.what() << "\n";
        return 1;
    }
}

static int run_doctor(
    const std::optional<std::wstring>& root_arg,
    const std::wstring& browser_override,
    const std::wstring& cache_path,
    bool json_out,
    const std::optional<std::wstring>& output_path,
    PSID user_sid
) {
    seb::json::JsonObj report;
    std::string text;
    auto add_kv = [&](const char* k, const std::string& v) {
        report.emplace_back(k, v);
        const bool use_col = !json_out && !output_path.has_value() && seb::ansi::state().stdout_color;
        if (!use_col) {
            text += std::string(k) + ": " + v + "\n";
            return;
        }
        std::string_view vcol = seb::ansi::kReset;
        if (v.starts_with("valid") || v.starts_with("ok") || v.starts_with("on (strict)") ||
            v.starts_with("on (enforced)") || v == "on" || v == "blocked" || v == "enabled" ||
            v == "none" || v.starts_with("ENABLED")) {
            vcol = seb::ansi::kBrightGreen;
        } else if (v.starts_with("invalid") || v.starts_with("error:") || v == "off" || v == "disabled") {
            vcol = seb::ansi::kBrightRed;
        } else if (v.starts_with("supported") || v == "unknown" || v == "partial" ||
                   v.starts_with("on (relaxed)") || v.starts_with("on (audit)") || v == "true") {
            vcol = seb::ansi::kYellow;
        }
        text += std::string(seb::ansi::kCyan) + k + std::string(seb::ansi::kReset) + ": " +
                std::string(vcol) + v + std::string(seb::ansi::kReset) + "\n";
    };
    add_kv("version", APP_VERSION);
    try {
        std::wstring root = root_arg.has_value() ? *root_arg : seb::detect_seb_root();
        add_kv("sebRoot", seb::win::wide_to_utf8(root));
        add_kv("sebVersion", seb::detect_seb_version(root));
        std::string salt = seb::extract_salt_const(root);
        add_kv("integritySalt", salt.size() == 40 ? "ok (40 hex chars)" : "unexpected length");
    } catch (const std::exception& ex) {
        add_kv("sebStatus", std::string("error: ") + ex.what());
    }
    try {
        std::wstring browser = browser_override.empty() ? seb::cdp::find_chrome_exe() : browser_override;
        add_kv("browser", seb::win::wide_to_utf8(browser));
        std::string bsig;
        bool bok = seb::win::verify_browser_signer_w(browser.c_str(), &bsig);
        add_kv("browserSignature", bok ? ("valid (" + bsig + ")") : ("invalid (" + bsig + ")"));
    } catch (const std::exception& ex) {
        add_kv("browser", std::string("error: ") + ex.what());
    }
    DWORD cattrs = GetFileAttributesW(cache_path.c_str());
    add_kv("cacheExists", (cattrs != INVALID_FILE_ATTRIBUTES && !(cattrs & FILE_ATTRIBUTE_DIRECTORY)) ? "true" : "false");
    add_kv("cachePath", seb::win::wide_to_utf8(cache_path));
    if (auto blocker = check_child_process_blockers()) {
        add_kv("launchBlocker", *blocker);
    } else {
        add_kv("launchBlocker", "none");
    }
    try {
        std::wstring root = root_arg.has_value() ? *root_arg : seb::detect_seb_root();
        std::wstring exe = seb::find_seb_exe(root);
        std::wstring dll = seb::find_seb_dll(root);
        LONG st_exe = 0, st_dll = 0;
        std::string detail_exe, detail_dll;
        bool ok_exe = seb::win::verify_authenticode_w(exe.c_str(), &st_exe, true, &detail_exe);
        bool ok_dll = seb::win::verify_authenticode_w(dll.c_str(), &st_dll, true, &detail_dll);
        add_kv("sebExeSignature", ok_exe ? ("valid (" + detail_exe + ")") : ("invalid (" + detail_exe + ")"));
        add_kv("sebDllSignature", ok_dll ? ("valid (" + detail_dll + ")") : ("invalid (" + detail_dll + ")"));
    } catch (...) {}
    {
        bool oi_enabled = false;
        bool oi_supported = seb::cdp::query_outside_in_status(&oi_enabled);
        add_kv("outsideIn", oi_supported ? (oi_enabled ? "supported (active)" : "supported (inactive)") : "unsupported");
    }
    {
        struct SysCodeIntegrityInfo { ULONG Length; ULONG CodeIntegrityOptions; };
        using NtQsiFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
        if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
            auto qsi = reinterpret_cast<NtQsiFn>(GetProcAddress(ntdll, "NtQuerySystemInformation"));
            SysCodeIntegrityInfo ci{sizeof(SysCodeIntegrityInfo), 0};
            ULONG ret_len = 0;
            if (qsi && qsi(0x67 /* SystemCodeIntegrityInformation */, &ci, sizeof(ci), &ret_len) == 0) {
                const ULONG o = ci.CodeIntegrityOptions;
                std::string flags;
                if (o & 0x01) flags += "ENABLED ";
                if (o & 0x02) flags += "TESTSIGN ";
                if (o & 0x400) flags += "HVCI_KMCI ";
                if (o & 0x1000) flags += "HVCI_STRICT ";
                if (o & 0x2000) flags += "HVCI_IUM ";
                while (!flags.empty() && flags.back() == ' ') flags.pop_back();
                add_kv("codeIntegrity", flags.empty() ? "none" : flags);
            }
        }
        BYTE sb = 0;
        DWORD sb_len = GetFirmwareEnvironmentVariableW(
            L"SecureBoot", L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}", &sb, sizeof(sb));
        if (sb_len == 1) {
            add_kv("uefiSecureBoot", sb ? "enabled" : "disabled");
        } else {
            add_kv("uefiSecureBoot", "unknown");
        }
    }
    {
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dcp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessDynamicCodePolicy, &dcp, sizeof(dcp))) {
            const bool strict = dcp.ProhibitDynamicCode && !dcp.AllowRemoteDowngrade && !dcp.AllowThreadOptOut;
            add_kv("mitigationACG", strict ? "on (strict)" : (dcp.ProhibitDynamicCode ? "on (relaxed)" : "off"));
        }
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY bsp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSignaturePolicy, &bsp, sizeof(bsp))) {
            const bool enforced = bsp.MicrosoftSignedOnly && !bsp.AuditMicrosoftSignedOnly;
            add_kv("mitigationMSOnly", enforced ? "on (enforced)" : (bsp.MicrosoftSignedOnly ? "on (audit)" : "off"));
        }
        PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfgp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessControlFlowGuardPolicy, &cfgp, sizeof(cfgp))) {
            std::string state = cfgp.EnableControlFlowGuard ? "on" : "off";
            if (cfgp.EnableControlFlowGuard && cfgp.StrictMode) state += " (strict)";
            add_kv("mitigationCFG", state);
        }
        PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY shcp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessStrictHandleCheckPolicy, &shcp, sizeof(shcp)))
            add_kv("mitigationStrictHandles", shcp.RaiseExceptionOnInvalidHandleReference ? "on" : "off");
        PROCESS_MITIGATION_IMAGE_LOAD_POLICY ilp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessImageLoadPolicy, &ilp, sizeof(ilp)))
            add_kv("mitigationImageLoad", (ilp.NoRemoteImages && ilp.NoLowMandatoryLabelImages && ilp.PreferSystem32Images) ? "on" : "partial");
        PROCESS_MITIGATION_FONT_DISABLE_POLICY fdp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessFontDisablePolicy, &fdp, sizeof(fdp)))
            add_kv("mitigationNonSystemFonts", fdp.DisableNonSystemFonts ? "blocked" : "allowed");
    }
    std::string out = json_out
        ? (seb::json::stringify(seb::json::JsonVal(std::move(report))) + "\n")
        : text;
    return emit_output(out, output_path, user_sid) ? 0 : 1;
}

