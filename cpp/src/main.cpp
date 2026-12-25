#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "ansi.hpp"
#include "hardening.hpp"
#include "fs_secure.hpp"
#include "cli.hpp"
#include "cdp.hpp"
#include "json.hpp"
#include "plist.hpp"
#include "seb.hpp"
#include "win_crypto.hpp"

#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Waits for and closes worker threads in the destructor. This keeps the task
// structures alive if unpacking/parsing the .seb file throws before the join.
class ThreadGroup {
public:
    explicit ThreadGroup(PSID user_sid = nullptr) noexcept : user_sid_(user_sid) {}
    ThreadGroup(const ThreadGroup&) = delete;
    ThreadGroup& operator=(const ThreadGroup&) = delete;

    ~ThreadGroup() { join_nothrow(); }

    HANDLE start(LPTHREAD_START_ROUTINE fn, void* arg) {
        handles_.reserve(handles_.size() + 1);
        raw_.reserve(raw_.size() + 1);
        const DWORD flags = user_sid_ ? CREATE_SUSPENDED : 0;
        seb::nt::NtHandle h(CreateThread(nullptr, 0, fn, arg, flags, nullptr));
        if (!h) return nullptr;
        if (user_sid_) {
            (void)harden_thread_dacl(h.get(), user_sid_);
            if (ResumeThread(h.get()) == static_cast<DWORD>(-1)) {
                // Safe: thread was created with CREATE_SUSPENDED and has never executed
                // any instruction (holds no locks, heap state, or kernel resources).
#pragma warning(suppress : 6258)
                TerminateThread(h.get(), 1);
                return nullptr;
            }
        }
        HANDLE raw = h.get();
        handles_.push_back(std::move(h));
        raw_.push_back(raw);
        return raw;
    }

    void join_checked() {
        if (handles_.empty()) return;
        const bool ok = seb::nt::nt_wait_all(raw_.data(), static_cast<ULONG>(raw_.size()));
        if (!ok) {
            join_each_fallback();
            throw std::runtime_error("nt_wait_all failed waiting for worker threads");
        }
        raw_.clear();
        handles_.clear();
    }

    void join_nothrow() noexcept {
        if (handles_.empty()) return;
        if (!seb::nt::nt_wait_all(raw_.data(), static_cast<ULONG>(raw_.size()))) {
            join_each_fallback();
            return;
        }
        raw_.clear();
        handles_.clear();
    }

    bool empty() const noexcept { return handles_.empty(); }

private:
    void join_each_fallback() noexcept {
        for (HANDLE h : raw_) {
            (void)WaitForSingleObject(h, INFINITE);
        }
        raw_.clear();
        handles_.clear();
    }

    PSID user_sid_ = nullptr;
    std::vector<seb::nt::NtHandle> handles_;
    std::vector<HANDLE> raw_;
};

static double elapsed_ms(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
}

static std::wstring get_module_path_w() {
    std::vector<wchar_t> buf(1024);
    while (true) {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) {
            throw std::runtime_error("GetModuleFileNameW failed (err=" + std::to_string(GetLastError()) + ")");
        }
        if (len < buf.size()) {
            return std::wstring(buf.data(), len);
        }
        if (buf.size() >= 32768) {
            throw std::runtime_error("executable path exceeds 32768 wchars");
        }
        buf.resize(buf.size() * 2);
    }
}

static bool is_lower_hex_len(std::string_view s, size_t expected_len) noexcept {
    if (s.size() != expected_len) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool is_valid_version_str(std::string_view s) noexcept {
    if (s.empty() || s.size() > 64) return false;
    bool prev_dot = true;
    for (char c : s) {
        if (c == '.') {
            if (prev_dot) return false;
            prev_dot = true;
        } else if (c >= '0' && c <= '9') {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return !prev_dot;
}

static bool is_valid_http_url(std::string_view s) noexcept {
    if (!(s.starts_with("https://") || s.starts_with("http://"))) return false;
    for (char ch : s) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c <= 0x20 || c == 0x7F) return false;
    }
    return true;
}

int wmain(int argc, wchar_t** argv) {
    // First line: restrict dynamic/delay-loaded DLL resolution strictly to System32
    // before any runtime load of version.dll, crypt32.dll, wintrust.dll, etc.
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    seb::ansi::init(false);
    VehGuard veh_guard;

    const auto total_start = std::chrono::steady_clock::now();

    std::optional<std::wstring> seb_path;
    std::optional<std::wstring> root_arg;
    std::optional<std::wstring> output_path;
    std::optional<std::wstring> cache_path_arg;
    std::optional<std::wstring> profile_dir_arg;
    std::optional<std::wstring> url_override;
    std::optional<std::wstring> browser_override;
    std::optional<std::string> request_hash_url;
    std::vector<std::string> routes;
    std::vector<std::wstring> extra_browser_args;
    std::string out_format = "kv";
    std::string key_only;
    uint16_t debug_port = 0;
    DWORD cdp_timeout_ms = 15000;
    bool no_cache = false;
    bool verify_cache = false;
    bool clear_cache = false;
    bool cache_info = false;
    bool doctor = false;
    bool dump_info = false;
    bool dump_xml = false;
    bool launch = false;
    bool headless = false;
    bool no_defuser = false;
    bool no_console_forward = false;
    bool no_auto_navigate = false;
    bool dump_headers = false;
    bool insecure = false;
    bool expose_cmp = false;
    bool log_crypto = false;
    bool allow_unsigned_seb = false;
    bool allow_unsafe_browser_args = false;
    bool no_mitigations = false;
    bool timing = false;
    bool no_color = false;
    bool quiet = false;
    bool verbose = false;
    bool end_of_opts = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring_view warg(argv[i]);
        if (!end_of_opts && warg == L"--") {
            end_of_opts = true;
        } else if (!end_of_opts && warg == L"--root") {
            if (++i >= argc) return print_usage_err("--root requires a value");
            root_arg = std::wstring(argv[i]);
        } else if (!end_of_opts && warg.starts_with(L"--root=")) {
            root_arg = std::wstring(warg.substr(7));
        } else if (!end_of_opts && warg == L"--route") {
            if (++i >= argc) return print_usage_err("--route requires a value");
            routes.push_back(seb::win::wide_to_utf8(argv[i]));
        } else if (!end_of_opts && warg.starts_with(L"--route=")) {
            routes.push_back(seb::win::wide_to_utf8(warg.substr(8)));
        } else if (!end_of_opts && warg == L"--url") {
            if (++i >= argc) return print_usage_err("--url requires a value");
            url_override = std::wstring(argv[i]);
        } else if (!end_of_opts && warg.starts_with(L"--url=")) {
            url_override = std::wstring(warg.substr(6));
        } else if (!end_of_opts && warg == L"--browser") {
            if (++i >= argc) return print_usage_err("--browser requires a path");
            browser_override = std::wstring(argv[i]);
        } else if (!end_of_opts && warg == L"--browser-arg") {
            if (++i >= argc) return print_usage_err("--browser-arg requires a value");
            extra_browser_args.push_back(std::wstring(argv[i]));
        } else if (!end_of_opts && warg == L"--profile-dir") {
            if (++i >= argc) return print_usage_err("--profile-dir requires a path");
            profile_dir_arg = std::wstring(argv[i]);
        } else if (!end_of_opts && warg == L"--cache-path") {
            if (++i >= argc) return print_usage_err("--cache-path requires a path");
            cache_path_arg = std::wstring(argv[i]);
        } else if (!end_of_opts && (warg == L"--output" || warg == L"-o")) {
            if (++i >= argc) return print_usage_err("--output requires a path");
            output_path = std::wstring(argv[i]);
        } else if (!end_of_opts && warg == L"--format") {
            if (++i >= argc) return print_usage_err("--format requires kv|json|env|ps|cmd|plain");
            out_format = seb::win::wide_to_utf8(argv[i]);
        } else if (!end_of_opts && warg.starts_with(L"--format=")) {
            out_format = seb::win::wide_to_utf8(warg.substr(9));
        } else if (!end_of_opts && warg == L"--json") {
            out_format = "json";
        } else if (!end_of_opts && warg == L"--key-only") {
            if (++i >= argc) return print_usage_err("--key-only requires 'config' or 'browser'");
            key_only = seb::win::wide_to_utf8(argv[i]);
            if (key_only != "config" && key_only != "browser") {
                return print_usage_err("--key-only must be 'config' or 'browser'");
            }
        } else if (!end_of_opts && warg == L"--request-hash") {
            if (++i >= argc) return print_usage_err("--request-hash requires a URL");
            request_hash_url = seb::win::wide_to_utf8(argv[i]);
        } else if (!end_of_opts && warg == L"--port") {
            if (++i >= argc) return print_usage_err("--port requires a number (0-65535)");
            std::string p_str = seb::win::wide_to_utf8(argv[i]);
            uint32_t p_val = 0;
            auto [pp, pec] = std::from_chars(p_str.data(), p_str.data() + p_str.size(), p_val);
            if (pec != std::errc{} || pp != p_str.data() + p_str.size() || p_val > 65535) {
                return print_usage_err("--port must be between 0 and 65535");
            }
            debug_port = static_cast<uint16_t>(p_val);
        } else if (!end_of_opts && warg == L"--cdp-timeout") {
            if (++i >= argc) return print_usage_err("--cdp-timeout requires milliseconds");
            std::string t_str = seb::win::wide_to_utf8(argv[i]);
            uint32_t t_val = 0;
            auto [tp, tec] = std::from_chars(t_str.data(), t_str.data() + t_str.size(), t_val);
            if (tec != std::errc{} || tp != t_str.data() + t_str.size() || t_val == 0 || t_val > 300000) {
                return print_usage_err("--cdp-timeout must be between 1 and 300000");
            }
            cdp_timeout_ms = static_cast<DWORD>(t_val);
        } else if (!end_of_opts && warg == L"--no-cache") {
            no_cache = true;
        } else if (!end_of_opts && warg == L"--verify-cache") {
            verify_cache = true;
        } else if (!end_of_opts && warg == L"--clear-cache") {
            clear_cache = true;
        } else if (!end_of_opts && warg == L"--cache-info") {
            cache_info = true;
        } else if (!end_of_opts && (warg == L"--check-env" || warg == L"--doctor")) {
            doctor = true;
        } else if (!end_of_opts && warg == L"--info") {
            dump_info = true;
        } else if (!end_of_opts && warg == L"--dump-xml") {
            dump_xml = true;
        } else if (!end_of_opts && warg == L"--launch") {
            launch = true;
        } else if (!end_of_opts && warg == L"--headless") {
            headless = true;
        } else if (!end_of_opts && warg == L"--no-defuser") {
            no_defuser = true;
        } else if (!end_of_opts && warg == L"--no-console-forward") {
            no_console_forward = true;
        } else if (!end_of_opts && warg == L"--no-auto-navigate") {
            no_auto_navigate = true;
        } else if (!end_of_opts && warg == L"--dump-headers") {
            dump_headers = true;
        } else if (!end_of_opts && warg == L"--insecure") {
            insecure = true;
        } else if (!end_of_opts && warg == L"--expose-cmp") {
            expose_cmp = true;
        } else if (!end_of_opts && warg == L"--log-crypto") {
            log_crypto = true;
        } else if (!end_of_opts && warg == L"--allow-unsigned-seb") {
            allow_unsigned_seb = true;
        } else if (!end_of_opts && warg == L"--allow-unsafe-browser-args") {
            allow_unsafe_browser_args = true;
#ifndef NDEBUG
        } else if (!end_of_opts && warg == L"--no-mitigations") {
            no_mitigations = true;
#endif
        } else if (!end_of_opts && warg == L"--timing") {
            timing = true;
        } else if (!end_of_opts && warg == L"--no-color") {
            no_color = true;
        } else if (!end_of_opts && (warg == L"-q" || warg == L"--quiet")) {
            quiet = true;
        } else if (!end_of_opts && (warg == L"-v" || warg == L"--verbose")) {
            verbose = true;
        } else if (!end_of_opts && (warg == L"-V" || warg == L"--version")) {
            std::cout << "seb_keys " << APP_VERSION << " (Windows x64, MSVC C++26, "
#ifdef NDEBUG
                      << "Release"
#else
                      << "Debug"
#endif
                      << ")\n";
            return 0;
        } else if (!end_of_opts && (warg == L"-h" || warg == L"--help")) {
            std::cout << USAGE;
            return 0;
        } else if (!end_of_opts && !warg.empty() && warg[0] == L'-') {
            return print_usage_err("unknown option: " + seb::win::wide_to_utf8(warg));
        } else {
            if (seb_path.has_value()) {
                return print_usage_err("unexpected positional argument: " + seb::win::wide_to_utf8(warg));
            }
            seb_path = std::wstring(warg);
        }
    }

    if (!allow_unsafe_browser_args) {
        for (const auto& ba : extra_browser_args) {
            if (is_unsafe_browser_arg(ba)) {
                return print_usage_err(
                    "blocked unsafe --browser-arg: " + seb::win::wide_to_utf8(ba) +
                    " (pass --allow-unsafe-browser-args to override)");
            }
        }
    }

    if (out_format != "kv" && out_format != "json" && out_format != "env" &&
        out_format != "ps" && out_format != "cmd" && out_format != "plain") {
        return print_usage_err("unknown --format value: " + out_format);
    }

    if (no_color) seb::ansi::init(true);
    if (output_path.has_value() || out_format != "kv" || !key_only.empty()) {
        seb::ansi::disable_stdout();
    }

    std::vector<std::string> mitigation_warnings;
    std::vector<uint8_t> user_sid_buf;
    if (!no_mitigations) {
        enable_process_mitigations(mitigation_warnings, user_sid_buf);
    } else if (verbose && !quiet) {
        std::cerr << "[mitigation] WARNING: disabled via --no-mitigations\n";
    }
    PSID user_sid = user_sid_buf.empty() ? nullptr : user_sid_buf.data();

    if (!no_mitigations && !launch && !doctor) {
        enable_win32k_disable_mitigation(mitigation_warnings);
        enable_child_process_mitigation(mitigation_warnings);
        enable_self_job_lockdown(mitigation_warnings);
    }

    if (verbose && !quiet) {
        for (const auto& w : mitigation_warnings) {
            std::cerr << "[mitigation] WARNING: " << w << "\n";
        }
    }

    std::wstring exe_path = get_module_path_w();
    std::wstring exe_dir(seb::parent_path_w(exe_path));
    std::wstring cache_path = cache_path_arg.has_value()
        ? *cache_path_arg
        : seb::join_path_w(exe_dir, L".seb_tree_cache.json");
    std::wstring cache_blob_path = cache_path + L".blob";
    std::wstring profile_dir = profile_dir_arg.has_value()
        ? *profile_dir_arg
        : seb::join_path_w(exe_dir, L".seb_chrome_profile");

    if (output_path.has_value() && has_reparse_ancestor_w(*output_path)) {
        return print_usage_err("refusing to write --output through a symlink/reparse point");
    }
    if (cache_path_arg.has_value() && has_reparse_ancestor_w(*cache_path_arg)) {
        return print_usage_err("refusing to use --cache-path through a symlink/reparse point");
    }

    if (clear_cache) {
        if (GetFileAttributesW(cache_blob_path.c_str()) != INVALID_FILE_ATTRIBUTES) {
            (void)DeleteFileW(cache_blob_path.c_str());
        }
        if (GetFileAttributesW(cache_path.c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (!DeleteFileW(cache_path.c_str())) {
                std::cerr << "error: failed to delete cache file (err=" << GetLastError() << ")\n";
                return 1;
            }
            if (!quiet) std::cerr << "[seb] cleared cache: " << seb::win::wide_to_utf8(cache_path) << "\n";
        } else if (!quiet) {
            std::cerr << "[seb] cache already absent: " << seb::win::wide_to_utf8(cache_path) << "\n";
        }
        if (!seb_path.has_value() && !cache_info && !doctor) return 0;
    }

    if (cache_info) {
        return run_cache_info(cache_path, out_format == "json", output_path, user_sid);
    }

    if (doctor) {
        return run_doctor(root_arg, browser_override.value_or(L""), cache_path, out_format == "json", output_path, user_sid);
    }

    if (routes.empty()) {
        routes.push_back("https://sarathi.parivahan.gov.in/*");
    }
    for (const auto& rp : routes) {
        if (!is_valid_http_url(rp)) {
            return print_usage_err("--route must be a valid http:// or https:// URL without spaces or control chars");
        }
    }

    if (!seb_path.has_value()) return print_usage_err("the following arguments are required: seb");
    if (!seb::is_file_w(seb_path->c_str())) return print_usage_err("file not found: " + seb::win::wide_to_utf8(*seb_path));
    if (url_override.has_value()) {
        std::string u = seb::win::wide_to_utf8(*url_override);
        if (!is_valid_http_url(u)) {
            return print_usage_err("--url must be a valid http:// or https:// URL without spaces or control chars");
        }
    }

    if (launch) {
        SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    }

    // Fast standalone paths for --dump-xml / --info (do not require SEB install tree scan).
    if (dump_xml || dump_info) {
        try {
            auto raw = read_seb_file_secure_w(seb_path->c_str(), 64ULL * 1024 * 1024);
            seb::win::SecureVectorGuard raw_guard(raw);
            if (!seb::looks_like_seb_container(
                    std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()))) {
                throw std::runtime_error("input is not a valid SEB configuration");
            }
            auto [xml, mode] = seb::unpack_container(std::move(raw));
            seb::win::SecureVectorGuard xml_guard(xml);
            if (dump_xml) {
                std::string xml_out(reinterpret_cast<const char*>(xml.data()), xml.size());
                if (!emit_output(xml_out, output_path, user_sid)) return 1;
                return 0;
            }
            auto settings = seb::plist::load_settings_xml_bytes(xml);
            auto purpose = seb::detect_purpose(mode, settings);
            std::string salt;
            try { salt = seb::salt_hex(settings); } catch (...) { salt = "<missing>"; }
            std::string su = seb::get_start_url(settings).value_or(seb::cdp::DEFAULT_URL);
            std::string ck = seb::plist::exam_configuration_key(settings, purpose);
            std::string orig_ver = "<none>";
            if (const auto* ov = seb::plist::find_key(settings, "originatorVersion")) {
                if (const auto* s = std::get_if<seb::plist::PlistStr>(&ov->data); s && s->text) orig_ver = *s->text;
            }
            std::string out;
            if (out_format == "json") {
                seb::json::JsonObj o;
                o.emplace_back("path", seb::win::wide_to_utf8(full_path_w(seb_path->c_str())));
                o.emplace_back("mode", mode);
                o.emplace_back("purpose", purpose);
                o.emplace_back("startUrl", su);
                o.emplace_back("examKeySalt", salt);
                o.emplace_back("originatorVersion", orig_ver);
                o.emplace_back("keyCount", static_cast<uint64_t>(settings.size()));
                o.emplace_back("configKey", ck);
                out = seb::json::stringify(seb::json::JsonVal(std::move(o))) + "\n";
            } else {
                out += "path:              " + seb::win::wide_to_utf8(full_path_w(seb_path->c_str())) + "\n";
                out += "mode:              " + mode + "\n";
                out += "purpose:           " + purpose + "\n";
                out += "startUrl:          " + su + "\n";
                out += "examKeySalt:       " + salt + "\n";
                out += "originatorVersion: " + orig_ver + "\n";
                out += "keyCount:          " + std::to_string(settings.size()) + "\n";
                out += "configKey:         " + ck + "\n";
            }
            return emit_output(out, output_path, user_sid) ? 0 : 1;
        } catch (const std::exception& ex) {
            return print_usage_err(ex.what());
        }
    }

    std::string version;
    std::string config_key;
    std::string browser_key;
    std::string start_url;
    std::string cache_state = "miss";
    double parse_ms = 0.0;
    double analysis_ms = 0.0;

    try {
        std::wstring root = root_arg.has_value() ? *root_arg : seb::detect_seb_root();

        auto [seb_mtime, seb_size] = file_mtime_and_size_w(seb_path->c_str());
        if (seb_size > 64ULL * 1024 * 1024) {
            throw std::runtime_error("input .seb file exceeds 64 MiB limit");
        }
        std::wstring exe = seb::find_seb_exe(root);
        auto [exe_mtime, exe_size] = file_mtime_and_size_w(exe.c_str());

        std::string root_key = seb::win::wide_to_utf8(full_path_w(root.c_str()));
        std::string seb_abs = seb::win::wide_to_utf8(full_path_w(seb_path->c_str()));

        bool install_cached = false;
        bool exam_cached = false;
        std::string cached_version;
        std::string cached_salt_const;
        std::vector<uint8_t> cached_tree;
        cache_state = "miss";

        DWORD cache_attrs = INVALID_FILE_ATTRIBUTES;
        if (no_cache) {
            if (verbose && !quiet) std::cerr << "[seb] cache=disabled root=" << root_key << "\n";
        } else if ((cache_attrs = GetFileAttributesW(cache_path.c_str())) != INVALID_FILE_ATTRIBUTES &&
                   (cache_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                   (cache_attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            try {
                auto read_cache_secure = [&]() -> std::vector<uint8_t> {
                    constexpr uint64_t kMaxCacheBytes = 16ULL * 1024 * 1024;
                    HANDLE raw_fh = CreateFileW(
                        cache_path.c_str(), GENERIC_READ | READ_CONTROL,
                        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
                    if (raw_fh == INVALID_HANDLE_VALUE) {
                        throw std::runtime_error("failed to open cache file");
                    }
                    seb::nt::NtHandle fh(raw_fh);
                    BY_HANDLE_FILE_INFORMATION fi{};
                    if (!GetFileInformationByHandle(fh.get(), &fi) ||
                        (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                        (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                        fi.nNumberOfLinks != 1) {
                        throw std::runtime_error("cache file failed reparse/hardlink verification");
                    }
                    if (user_sid) {
                        PSID owner = nullptr;
                        PACL dacl = nullptr;
                        PSECURITY_DESCRIPTOR sd = nullptr;
                        DWORD rc = GetSecurityInfo(
                            fh.get(), SE_FILE_OBJECT,
                            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                            &owner, nullptr, &dacl, nullptr, &sd);
                        if (rc != ERROR_SUCCESS || !sd) throw std::runtime_error("cache DACL query failed");
                        bool ok = owner && EqualSid(owner, user_sid) && dacl != nullptr;
                        if (ok) {
                            ACL_SIZE_INFORMATION asi{};
                            if (!GetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation)) {
                                ok = false;
                            } else {
                                for (DWORD i = 0; i < asi.AceCount; ++i) {
                                    void* ace_ptr = nullptr;
                                    if (!GetAce(dacl, i, &ace_ptr) || !ace_ptr) continue;
                                    auto* hdr = static_cast<ACE_HEADER*>(ace_ptr);
                                    if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                                        auto* aa = static_cast<ACCESS_ALLOWED_ACE*>(ace_ptr);
                                        constexpr DWORD kWriteMask =
                                            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD |
                                            WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE | GENERIC_ALL;
                                        if ((aa->Mask & kWriteMask) != 0 && !EqualSid(reinterpret_cast<PSID>(&aa->SidStart), user_sid)) {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        LocalFree(sd);
                        if (!ok) throw std::runtime_error("cache file failed owner/DACL verification");
                    }
                    uint64_t fsz = (static_cast<uint64_t>(fi.nFileSizeHigh) << 32) | fi.nFileSizeLow;
                    if (fsz == 0 || fsz > kMaxCacheBytes) throw std::runtime_error("cache file size out of range");
                    std::vector<uint8_t> out(static_cast<size_t>(fsz));
                    size_t off = 0;
                    while (off < out.size()) {
                        DWORD chunk = static_cast<DWORD>((std::min<size_t>)(out.size() - off, 0x40000000ULL));
                        DWORD got = 0;
                        if (!ReadFile(fh.get(), out.data() + off, chunk, &got, nullptr) || got == 0) {
                            throw std::runtime_error("cache file short read");
                        }
                        off += got;
                    }
                    return out;
                };
                auto bytes = read_cache_secure();
                auto cached = seb::json::parse(
                    std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
                const auto* last = cached.get("last_seb");
                auto str_eq = [](const seb::json::JsonVal* v, const std::string& expected) {
                    return v && v->as_str() && *v->as_str() == expected;
                };
                auto u64_eq = [](const seb::json::JsonVal* v, uint64_t expected) {
                    uint64_t got = 0;
                    if (v && v->get_u64(got)) return got == expected;
                    if (v && v->as_str()) {
                        const std::string& s = *v->as_str();
                        if (s.empty()) return false;
                        uint64_t parsed = 0;
                        auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), parsed);
                        return ec == std::errc{} && ptr == s.data() + s.size() && parsed == expected;
                    }
                    return false;
                };

                const auto* v_ver = cached.get("seb_version");
                const auto* v_salt = cached.get("integrity_salt");
                const auto* v_tree = cached.get("prefix_b64");
                if (!v_tree) v_tree = cached.get("tree_b64");
                const auto* v_tree_hash = cached.get("tree_sha256");

                const bool has_tree_source = (v_tree && v_tree->as_str()) ||
                    (GetFileAttributesW(cache_blob_path.c_str()) != INVALID_FILE_ATTRIBUTES);
                const bool install_meta_ok =
                    str_eq(cached.get("root"), root_key) &&
                    u64_eq(cached.get("mtime_ns"), exe_mtime) &&
                    u64_eq(cached.get("size"), exe_size) &&
                    v_ver && v_ver->as_str() && is_valid_version_str(*v_ver->as_str()) &&
                    v_salt && v_salt->as_str() && is_lower_hex_len(*v_salt->as_str(), 40) &&
                    has_tree_source &&
                    v_tree_hash && v_tree_hash->as_str() && is_lower_hex_len(*v_tree_hash->as_str(), 64);

                if (install_meta_ok && last &&
                    str_eq(last->get("path"), seb_abs) &&
                    u64_eq(last->get("mtime_ns"), seb_mtime) &&
                    u64_eq(last->get("size"), seb_size)) {
                    const auto* v_ck = last->get("config_key");
                    const auto* v_bk = last->get("browser_key");
                    const auto* v_su = last->get("start_url");
                    bool mac_ok = false;
                    if (const auto* v_mac = cached.get("dpapi_mac_b64"); v_mac && v_mac->as_str()) {
                        try {
                            auto blob = seb::win::base64_decode(*v_mac->as_str());
                            auto unsealed = seb::win::dpapi_unprotect(blob.data(), blob.size());
                            auto frame = [](std::string_view s) {
                                return std::to_string(s.size()) + ":" + std::string(s) + "|";
                            };
                            std::string expected = "v2|" + frame(*v_tree_hash->as_str()) + frame(*v_ck->as_str()) +
                                                   frame(*v_bk->as_str()) + frame(*v_su->as_str()) + frame(root_key);
                            auto exp_hash = seb::win::sha256_raw(
                                reinterpret_cast<const uint8_t*>(expected.data()), expected.size());
                            mac_ok = (unsealed.size() == 32) &&
                                seb::win::const_time_eq(
                                    std::string_view(reinterpret_cast<const char*>(unsealed.data()), 32),
                                    std::string_view(reinterpret_cast<const char*>(exp_hash.data()), 32));
                        } catch (...) {
                            mac_ok = false;
                        }
                    }
                    bool tree_ok = mac_ok;
                    if (!tree_ok || verify_cache) {
                        std::vector<uint8_t> check_tree;
                        if (v_tree && v_tree->as_str()) {
                            check_tree = seb::win::base64_decode(*v_tree->as_str());
                        } else {
                            check_tree = read_seb_file_secure_w(cache_blob_path.c_str(), 16ULL * 1024 * 1024);
                        }
                        tree_ok = !check_tree.empty() &&
                            seb::win::sha256_hex(check_tree.data(), check_tree.size()) == *v_tree_hash->as_str();
                    }
                    if (tree_ok &&
                        v_ck && v_ck->as_str() && is_lower_hex_len(*v_ck->as_str(), 64) &&
                        v_bk && v_bk->as_str() && is_lower_hex_len(*v_bk->as_str(), 64) &&
                        v_su && v_su->as_str() && is_valid_http_url(*v_su->as_str())) {
                        // Full exam cache hit: skip base64 decoding and SHA-256 verification of the unused tree blob.
                        cached_version = *v_ver->as_str();
                        version = cached_version;
                        config_key = *v_ck->as_str();
                        browser_key = *v_bk->as_str();
                        start_url = *v_su->as_str();
                        install_cached = true;
                        exam_cached = true;
                        cache_state = "hit";
                    }
                }

                if (!exam_cached && install_meta_ok) {
                    try {
                        if (v_tree && v_tree->as_str()) {
                            cached_tree = seb::win::base64_decode(*v_tree->as_str());
                        } else {
                            cached_tree = read_seb_file_secure_w(cache_blob_path.c_str(), 16ULL * 1024 * 1024);
                        }
                        cached_version = *v_ver->as_str();
                        cached_salt_const = *v_salt->as_str();
                        install_cached = !cached_tree.empty() &&
                            seb::win::sha256_hex(cached_tree.data(), cached_tree.size()) == *v_tree_hash->as_str();
                        if (!install_cached) {
                            cached_tree.clear();
                            cache_state = "miss";
                        } else {
                            cache_state = "install-hit";
                        }
                    } catch (...) {
                        install_cached = false;
                        cached_tree.clear();
                        cache_state = "miss";
                    }
                }
            } catch (...) {
                install_cached = false;
                exam_cached = false;
                cached_tree.clear();
                cache_state = "miss";
            }
            if (verbose) {
                std::string_view ccol = (cache_state == "hit") ? seb::ansi::kBrightGreen
                                      : (cache_state == "install-hit") ? seb::ansi::kCyan
                                      : seb::ansi::kYellow;
                std::cerr << seb::ansi::err(seb::ansi::kBrightGreen) << "[seb] " << seb::ansi::err(seb::ansi::kReset)
                          << "cache=" << seb::ansi::err(ccol) << cache_state << seb::ansi::err(seb::ansi::kReset)
                          << " root=" << root_key;
                if (install_cached) std::cerr << " version=" << seb::ansi::err(seb::ansi::kCyan) << cached_version << seb::ansi::err(seb::ansi::kReset);
                std::cerr << "\n";
            }
        } else if (verbose) {
            if (cache_attrs != INVALID_FILE_ATTRIBUTES && (cache_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                std::cerr << "[seb] WARNING: ignoring cache file because it is a symlink/reparse point\n";
            }
            std::cerr << "[seb] cache=miss root=" << root_key << "\n";
        }

        if (!exam_cached) {
            // Read and sanity-check the .seb once, before the expensive tree
            // scan starts. An obviously invalid file now fails in a few
            // milliseconds instead of waiting for the full fingerprint.
            std::vector<uint8_t> raw;
            seb::win::SecureVectorGuard raw_guard(raw);
            try {
                raw = read_seb_file_secure_w(seb_path->c_str(), 64ULL * 1024 * 1024);
            } catch (const std::exception& e) {
                throw std::runtime_error("failed to read " + seb::win::wide_to_utf8(*seb_path) +
                                         ": " + e.what());
            }
            if (!seb::looks_like_seb_container(
                    std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()))) {
                throw std::runtime_error("input is not a valid SEB configuration");
            }

            std::string salt;
            std::string salt_const;
            std::vector<uint8_t> tree;

            auto parse_exam = [&] {
                const auto parse_start = std::chrono::steady_clock::now();
                auto [xml, mode] = seb::unpack_container(std::move(raw));
                seb::win::SecureVectorGuard xml_guard(xml);
                auto settings = seb::plist::load_settings_xml_bytes(xml);
                seb::win::wipe_vector(xml);
                auto purpose = seb::detect_purpose(mode, settings);
                salt = seb::salt_hex(settings);
                config_key = seb::plist::exam_configuration_key(settings, purpose);
                start_url = seb::get_start_url(settings).value_or(seb::cdp::DEFAULT_URL);
                parse_ms = elapsed_ms(parse_start);
            };

            if (install_cached) {
                // The SEB installation is unchanged, so the expensive tree
                // fingerprint (and its version/salt) can be reused. Only the
                // new .seb file has to be parsed.
                version = cached_version;
                salt_const = cached_salt_const;
                tree = std::move(cached_tree);
                parse_exam();
                if (verbose) {
                    std::cerr << "[seb] reused_tree=" << tree.size()
                              << " bytes config_parse=" << parse_ms << "ms\n";
                }
            } else {
                struct VerTask {
                    const std::wstring* root;
                    bool verify_sig;
                    std::string result;
                    std::string error;
                } ver_task{&root, !allow_unsigned_seb, {}, {}};

                struct SaltTask {
                    const std::wstring* root;
                    bool verify_sig;
                    std::string result;
                    std::string error;
                } salt_task{&root, !allow_unsigned_seb, {}, {}};

                struct TreeTask {
                    const std::wstring* root;
                    std::vector<uint8_t> result;
                    std::string error;
                } tree_task{&root, {}, {}};

                const auto analysis_start = std::chrono::steady_clock::now();
                ThreadGroup workers(user_sid);
                const HANDLE th_ver = workers.start([](LPVOID p) -> DWORD {
                    auto* t = static_cast<VerTask*>(p);
                    try { t->result = seb::detect_seb_version(*t->root, t->verify_sig); }
                    catch (const std::exception& e) { t->error = e.what(); }
                    catch (...) { t->error = "unknown worker error"; }
                    return 0;
                }, &ver_task);
                const HANDLE th_salt = workers.start([](LPVOID p) -> DWORD {
                    auto* t = static_cast<SaltTask*>(p);
                    try { t->result = seb::extract_salt_const(*t->root, t->verify_sig); }
                    catch (const std::exception& e) { t->error = e.what(); }
                    catch (...) { t->error = "unknown worker error"; }
                    return 0;
                }, &salt_task);
                const HANDLE th_tree = workers.start([](LPVOID p) -> DWORD {
                    auto* t = static_cast<TreeTask*>(p);
                    try { t->result = seb::tree_fingerprint_bytes(*t->root); }
                    catch (const std::exception& e) { t->error = e.what(); }
                    catch (...) { t->error = "unknown worker error"; }
                    return 0;
                }, &tree_task);

                // Thread creation can fail under extreme handle pressure; run
                // the work inline in that case so the result is still produced.
                if (!th_ver) ver_task.result = seb::detect_seb_version(root, !allow_unsigned_seb);
                if (!th_salt) salt_task.result = seb::extract_salt_const(root, !allow_unsigned_seb);
                if (!th_tree) tree_task.result = seb::tree_fingerprint_bytes(root);

                parse_exam();
                workers.join_checked();
                analysis_ms = elapsed_ms(analysis_start);
                if (verbose && !quiet) {
                    std::cerr << "[seb] config_parse=" << parse_ms
                              << "ms analysis_total=" << analysis_ms << "ms\n";
                }

                if (!ver_task.error.empty()) throw std::runtime_error(ver_task.error);
                if (!salt_task.error.empty()) throw std::runtime_error(salt_task.error);
                if (!tree_task.error.empty()) throw std::runtime_error(tree_task.error);

                version = std::move(ver_task.result);
                salt_const = std::move(salt_task.result);
                tree = std::move(tree_task.result);
            }

            browser_key = seb::compute_browser_key(tree, config_key, salt, salt_const);

            if (!no_cache) {
                try {
                    seb::json::JsonObj last_seb;
                    last_seb.emplace_back("path", seb_abs);
                    last_seb.emplace_back("mtime_ns", seb_mtime);
                    last_seb.emplace_back("size", seb_size);
                    last_seb.emplace_back("config_key", config_key);
                    last_seb.emplace_back("browser_key", browser_key);
                    last_seb.emplace_back("start_url", start_url);

                    seb::json::JsonObj payload;
                    payload.emplace_back("root", root_key);
                    payload.emplace_back("mtime_ns", exe_mtime);
                    payload.emplace_back("size", exe_size);
                    payload.emplace_back("seb_version", version);
                    payload.emplace_back("integrity_salt", salt_const);
                    // Store raw tree bytes in a sidecar blob file so full cache hits
                    // skip reading and JSON-parsing the large base64-encoded tree blob.
                    std::string tree_h = seb::win::sha256_hex(tree.data(), tree.size());
                    if (!write_file_atomic_user_only_w(cache_blob_path, tree.data(), tree.size(), user_sid)) {
                        payload.emplace_back("prefix_b64", seb::win::base64_encode(tree.data(), tree.size()));
                    }
                    payload.emplace_back("tree_sha256", tree_h);
                    {
                        auto frame = [](std::string_view s) {
                            return std::to_string(s.size()) + ":" + std::string(s) + "|";
                        };
                        std::string mac_in = "v2|" + frame(tree_h) + frame(config_key) +
                                             frame(browser_key) + frame(start_url) + frame(root_key);
                        auto mac_raw = seb::win::sha256_raw(
                            reinterpret_cast<const uint8_t*>(mac_in.data()), mac_in.size());
                        auto sealed = seb::win::dpapi_protect(mac_raw.data(), mac_raw.size());
                        payload.emplace_back("dpapi_mac_b64", seb::win::base64_encode(sealed.data(), sealed.size()));
                    }
                    payload.emplace_back("last_seb", std::move(last_seb));

                    std::string out_json = seb::json::stringify(
                        seb::json::JsonVal(std::move(payload)),
                        tree.size() * 4 / 3 + 1024);
                    if (!write_file_atomic_user_only_w(cache_path, out_json.data(), out_json.size(), user_sid) && verbose && !quiet) {
                        std::cerr << "[seb] WARNING: failed to atomically write cache file\n";
                    }
                } catch (...) {}
            }
        }
    } catch (const std::exception& ex) {
        return print_usage_err(ex.what());
    }

    if (url_override.has_value()) {
        start_url = seb::win::wide_to_utf8(*url_override);
    }

    const double total_ms = elapsed_ms(total_start);
    if (timing && !quiet) {
        std::string_view ccol = (cache_state == "hit") ? seb::ansi::kBrightGreen
                              : (cache_state == "install-hit") ? seb::ansi::kCyan
                              : seb::ansi::kYellow;
        std::cerr << seb::ansi::err(seb::ansi::kBold) << seb::ansi::err(seb::ansi::kBlue)
                  << "[timing] " << seb::ansi::err(seb::ansi::kReset)
                  << "cache=" << seb::ansi::err(ccol) << cache_state << seb::ansi::err(seb::ansi::kReset)
                  << " parse_ms=" << seb::ansi::err(seb::ansi::kBold) << parse_ms << seb::ansi::err(seb::ansi::kReset)
                  << " analysis_ms=" << seb::ansi::err(seb::ansi::kBold) << analysis_ms << seb::ansi::err(seb::ansi::kReset)
                  << " total_ms=" << seb::ansi::err(seb::ansi::kBold) << total_ms << seb::ansi::err(seb::ansi::kReset) << "\n";
    }

    std::string out_text;
    if (request_hash_url.has_value()) {
        const std::string cfg_h = seb::request_hash(*request_hash_url, config_key);
        const std::string req_h = seb::request_hash(*request_hash_url, browser_key);
        if (out_format == "json") {
            seb::json::JsonObj o;
            o.emplace_back("url", *request_hash_url);
            o.emplace_back("configKeyHash", cfg_h);
            o.emplace_back("requestHash", req_h);
            out_text = seb::json::stringify(seb::json::JsonVal(std::move(o))) + "\n";
        } else {
            out_text = "X-SafeExamBrowser-ConfigKeyHash=" + cfg_h + "\n"
                       "X-SafeExamBrowser-RequestHash=" + req_h + "\n";
        }
    } else if (!key_only.empty()) {
        out_text = (key_only == "config" ? config_key : browser_key) + "\n";
    } else if (out_format == "json") {
        seb::json::JsonObj o;
        o.emplace_back("configKey", config_key);
        o.emplace_back("browserExamKey", browser_key);
        o.emplace_back("sebVersion", version);
        o.emplace_back("startUrl", start_url);
        o.emplace_back("cacheState", cache_state);
        o.emplace_back("totalMs", total_ms);
        out_text = seb::json::stringify(seb::json::JsonVal(std::move(o))) + "\n";
    } else if (out_format == "env") {
        out_text = "SEB_CONFIG_KEY=" + config_key + "\nSEB_BROWSER_EXAM_KEY=" + browser_key + "\n";
    } else if (out_format == "ps") {
        out_text = "$env:SEB_CONFIG_KEY='" + config_key + "'\n$env:SEB_BROWSER_EXAM_KEY='" + browser_key + "'\n";
    } else if (out_format == "cmd") {
        out_text = "set SEB_CONFIG_KEY=" + config_key + "\nset SEB_BROWSER_EXAM_KEY=" + browser_key + "\n";
    } else if (out_format == "plain") {
        out_text = config_key + "\n" + browser_key + "\n";
    } else {
        if (seb::ansi::state().stdout_color) {
            out_text = std::string(seb::ansi::kBold) + std::string(seb::ansi::kCyan) + "configKey=" +
                       std::string(seb::ansi::kReset) + std::string(seb::ansi::kBrightGreen) + config_key +
                       std::string(seb::ansi::kReset) + "\n" +
                       std::string(seb::ansi::kBold) + std::string(seb::ansi::kCyan) + "browserExamKey=" +
                       std::string(seb::ansi::kReset) + std::string(seb::ansi::kBrightGreen) + browser_key +
                       std::string(seb::ansi::kReset) + "\n";
        } else {
            out_text = "configKey=" + config_key + "\nbrowserExamKey=" + browser_key + "\n";
        }
    }

    if (!emit_output(out_text, output_path, user_sid)) {
        std::cerr << "error: failed to write output file\n";
        return 1;
    }

    if (launch) {
        if (auto blocker = check_child_process_blockers()) {
            std::cerr << "launch error: cannot spawn browser — " << *blocker << "\n";
            return 1;
        }

        SetLastError(ERROR_SUCCESS);
        try {
            ensure_secure_profile_dir_w(profile_dir, user_sid);
            seb::cdp::LaunchOptions opts;
            opts.route_pattern = routes.front();
            if (routes.size() > 1) {
                opts.extra_routes.assign(routes.begin() + 1, routes.end());
            }
            if (browser_override.has_value()) opts.browser_exe_override = *browser_override;
            opts.extra_browser_args = extra_browser_args;
            opts.debug_port = debug_port;
            opts.cdp_timeout_ms = cdp_timeout_ms;
            opts.headless = headless;
            opts.no_defuser = no_defuser;
            opts.no_console_forward = no_console_forward;
            opts.no_auto_navigate = no_auto_navigate;
            opts.dump_headers = dump_headers;
            opts.insecure = insecure;
            opts.expose_cmp = expose_cmp;
            opts.log_crypto = log_crypto;
            opts.quiet = quiet;
            opts.verbose = verbose;
            opts.stop_flag = &g_stop_requested;
            seb::cdp::launch_cdp_browser(start_url, version, config_key, browser_key, profile_dir, opts);
        } catch (const std::exception& ex) {
            const DWORD last_err = GetLastError();
            diagnose_launch_error(ex, last_err, verbose && !quiet);
            return 1;
        }
    }
    return 0;
}