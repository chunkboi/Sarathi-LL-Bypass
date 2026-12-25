#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "ansi.hpp"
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

namespace {

constexpr DWORD kStatusInvalidHandle      = 0xC0000008UL; // StrictHandleCheck
constexpr DWORD kStatusAccessDenied       = 0xC0000022UL; // Win32k syscall / policy block
constexpr DWORD kStatusInvalidImageHash   = 0xC0000428UL; // MicrosoftSignedOnly
constexpr DWORD kStatusDynamicCodeBlocked = 0xC0000604UL; // ACG / ProhibitDynamicCode
constexpr DWORD kDelayLoadModNotFound     = 0xC06D007EUL; // Delay-load DLL blocked/missing
constexpr DWORD kDelayLoadProcNotFound    = 0xC06D007FUL; // Delay-load proc missing

// Stack-only stderr writer safe to call from a Vectored Exception Handler.
void veh_write_stderr(const char* data, size_t len) noexcept {
    HANDLE err_h = GetStdHandle(STD_ERROR_HANDLE);
    if (!err_h || err_h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(err_h, data, static_cast<DWORD>(len), &written, nullptr);
}

void veh_write_cstr(const char* s) noexcept {
    size_t n = 0;
    while (s[n] != '\0') ++n;
    veh_write_stderr(s, n);
}

void veh_write_hex(uintptr_t val, int digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[18];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < digits; ++i) {
        int shift = (digits - 1 - i) * 4;
        buf[2 + i] = kHex[(val >> shift) & 0xF];
    }
    veh_write_stderr(buf, static_cast<size_t>(digits + 2));
}

LONG CALLBACK mitigation_veh(PEXCEPTION_POINTERS ep) noexcept {
    if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;

    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    const char* reason = nullptr;

    switch (code) {
        case kStatusInvalidHandle:
            reason = "StrictHandleCheck (invalid or double-closed HANDLE)";
            break;
        case kStatusAccessDenied:
            reason = "Access denied (possible DisallowWin32kSystemCalls / policy trap)";
            break;
        case kStatusInvalidImageHash:
            reason = "Binary signature policy (MicrosoftSignedOnly rejected a DLL)";
            break;
        case kStatusDynamicCodeBlocked:
            reason = "Dynamic code policy (ACG blocked executable memory)";
            break;
        case kDelayLoadModNotFound:
            reason = "Delay-load DLL failed (possible MicrosoftSignedOnly / System32-only block)";
            break;
        case kDelayLoadProcNotFound:
            reason = "Delay-load procedure lookup failed";
            break;
        default:
            // Do not interfere with C++ exceptions (0xE06D7363) or normal runtime exceptions.
            return EXCEPTION_CONTINUE_SEARCH;
    }

    veh_write_cstr("[mitigation] FATAL TRAP code=");
    veh_write_hex(code, 8);
    veh_write_cstr(" addr=");
    veh_write_hex(reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress),
                  static_cast<int>(sizeof(uintptr_t) * 2));
    veh_write_cstr(" : ");
    veh_write_cstr(reason);
    veh_write_cstr("\n");

    return EXCEPTION_CONTINUE_SEARCH;
}

struct VehGuard {
    PVOID handle = nullptr;
    VehGuard() noexcept : handle(AddVectoredExceptionHandler(1, mitigation_veh)) {}
    ~VehGuard() {
        if (handle) RemoveVectoredExceptionHandler(handle);
    }
    VehGuard(const VehGuard&) = delete;
    VehGuard& operator=(const VehGuard&) = delete;
};

struct LocalAclGuard {
    PACL dacl = nullptr;
    ~LocalAclGuard() {
        if (dacl) LocalFree(dacl);
    }
    LocalAclGuard() = default;
    LocalAclGuard(const LocalAclGuard&) = delete;
    LocalAclGuard& operator=(const LocalAclGuard&) = delete;
};

} // namespace

static std::vector<uint8_t> get_token_user_sid_bytes(HANDLE tok, std::vector<std::string>* warnings = nullptr) {
    auto warn = [&](const std::string& msg) {
        if (warnings) warnings->push_back(msg);
    };

    DWORD sz = 0;
    if (!GetTokenInformation(tok, TokenUser, nullptr, 0, &sz) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        warn("GetTokenInformation(TokenUser, size) failed (err=" + std::to_string(GetLastError()) + ")");
        return {};
    }
    if (sz == 0) {
        warn("GetTokenInformation(TokenUser, size) returned 0");
        return {};
    }

    std::vector<uint8_t> ubuf(sz);
    if (!GetTokenInformation(tok, TokenUser, ubuf.data(), sz, &sz)) {
        warn("GetTokenInformation(TokenUser) failed (err=" + std::to_string(GetLastError()) + ")");
        return {};
    }

    auto* tu = reinterpret_cast<TOKEN_USER*>(ubuf.data());
    if (sz < sizeof(TOKEN_USER) || !tu->User.Sid || !IsValidSid(tu->User.Sid)) {
        warn("GetTokenInformation(TokenUser) returned invalid SID");
        return {};
    }
    DWORD sid_len = GetLengthSid(tu->User.Sid);
    std::vector<uint8_t> sid(sid_len);
    if (!CopySid(sid_len, sid.data(), tu->User.Sid)) {
        warn("CopySid failed (err=" + std::to_string(GetLastError()) + ")");
        return {};
    }
    return sid;
}

static bool build_user_only_dacl(
    PSID user_sid,
    DWORD access_mask,
    DWORD inheritance,
    LocalAclGuard& out_acl,
    DWORD* out_rc = nullptr
) {
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = access_mask;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = inheritance;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user_sid);

    DWORD rc = SetEntriesInAclW(1, &ea, nullptr, &out_acl.dacl);
    if (out_rc) *out_rc = rc;
    return rc == ERROR_SUCCESS && out_acl.dacl != nullptr;
}

static bool harden_thread_dacl(HANDLE thread_h, PSID user_sid, std::vector<std::string>* warnings = nullptr) {
    if (!thread_h || !user_sid) return false;
    LocalAclGuard acl;
    DWORD acl_rc = ERROR_SUCCESS;
    if (!build_user_only_dacl(
            user_sid,
            SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION,
            NO_INHERITANCE,
            acl,
            &acl_rc)) {
        if (warnings) warnings->push_back("thread SetEntriesInAclW failed (rc=" + std::to_string(acl_rc) + ")");
        return false;
    }
    DWORD sec_rc = SetSecurityInfo(
        thread_h, SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl.dacl, nullptr);
    if (sec_rc != ERROR_SUCCESS) {
        if (warnings) warnings->push_back("thread SetSecurityInfo failed (rc=" + std::to_string(sec_rc) + ")");
        return false;
    }
    return true;
}

static void strip_all_privileges_permanently(HANDLE tok, std::vector<std::string>& warnings) {
    DWORD priv_sz = 0;
    if (!GetTokenInformation(tok, TokenPrivileges, nullptr, 0, &priv_sz) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        warnings.push_back("GetTokenInformation(TokenPrivileges, size) failed (err=" +
                           std::to_string(GetLastError()) + ")");
        return;
    }
    if (priv_sz == 0) return;

    std::vector<uint8_t> pbuf(priv_sz);
    if (!GetTokenInformation(tok, TokenPrivileges, pbuf.data(), priv_sz, &priv_sz)) {
        warnings.push_back("GetTokenInformation(TokenPrivileges) failed (err=" +
                           std::to_string(GetLastError()) + ")");
        return;
    }

    auto* tp = reinterpret_cast<TOKEN_PRIVILEGES*>(pbuf.data());
    if (tp->PrivilegeCount == 0) return;

    for (DWORD i = 0; i < tp->PrivilegeCount; ++i) {
        tp->Privileges[i].Attributes = SE_PRIVILEGE_REMOVED;
    }
    SetLastError(ERROR_SUCCESS);
    if (!AdjustTokenPrivileges(tok, FALSE, tp, priv_sz, nullptr, nullptr) ||
        GetLastError() != ERROR_SUCCESS) {
        warnings.push_back("AdjustTokenPrivileges(SE_PRIVILEGE_REMOVED) failed (err=" +
                           std::to_string(GetLastError()) + ")");
    }
}

static bool is_reparse_point_w(const wchar_t* path) noexcept {
    DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

static bool has_reparse_ancestor_w(std::wstring_view path) noexcept {
    std::wstring cur(path);
    while (cur.size() > 3) {
        if (is_reparse_point_w(cur.c_str())) return true;
        size_t sep = cur.find_last_of(L"\\/");
        if (sep == std::wstring::npos || sep <= 2) break;
        cur.resize(sep);
    }
    return false;
}

static bool is_unsafe_browser_arg(std::wstring_view arg) noexcept {
    static constexpr std::wstring_view kBlockedPrefixes[] = {
        L"--no-sandbox",
        L"--no-zygote",
        L"--disable-gpu-sandbox",
        L"--disable-setuid-sandbox",
        L"--disable-web-security",
        L"--remote-debugging-address",
        L"--remote-debugging-port",
        L"--remote-debugging-pipe",
        L"--user-data-dir",
        L"--allow-running-insecure-content",
        L"--ignore-certificate-errors",
        L"--ignore-ssl-errors",
        L"--disable-site-isolation-trials",
        L"--disable-features=IsolateOrigins",
        L"--renderer-cmd-prefix",
        L"--gpu-launcher",
        L"--utility-cmd-prefix",
        L"--load-extension",
        L"--proxy-server",
        L"--host-resolver-rules",
    };
    for (auto p : kBlockedPrefixes) {
        if (arg.size() >= p.size() && seb::iequals_w(arg.substr(0, p.size()), p)) {
            if (arg.size() == p.size() || arg[p.size()] == L'=') return true;
        }
    }
    return false;
}

static bool write_file_atomic_user_only_w(
    const std::wstring& target_path,
    const void* data,
    size_t size,
    PSID user_sid
) {
    if (size > 0 && !data) {
        return false;
    }
    if (is_reparse_point_w(target_path.c_str())) {
        return false;
    }

    LocalAclGuard acl;
    SECURITY_DESCRIPTOR sd{};
    SECURITY_ATTRIBUTES sa{};
    SECURITY_ATTRIBUTES* psa = nullptr;
    if (user_sid &&
        build_user_only_dacl(user_sid, FILE_ALL_ACCESS, NO_INHERITANCE, acl) &&
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(&sd, TRUE, acl.dacl, FALSE) &&
        SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = &sd;
        sa.bInheritHandle = FALSE;
        psa = &sa;
    }

    const std::wstring tmp_path =
        target_path + L"." + std::to_wstring(GetCurrentProcessId()) +
        L"." + std::to_wstring(GetTickCount64()) + L".tmp";

    {
        HANDLE raw_fh = CreateFileW(
            tmp_path.c_str(),
            GENERIC_WRITE,
            0,
            psa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (raw_fh == INVALID_HANDLE_VALUE) return false;
        seb::nt::NtHandle fh(raw_fh);

        const auto* bytes = static_cast<const uint8_t*>(data);
        size_t off = 0;
        while (off < size) {
            DWORD chunk = static_cast<DWORD>((std::min<size_t>)(size - off, 0x40000000ULL));
            DWORD written = 0;
            if (!WriteFile(fh.get(), bytes + off, chunk, &written, nullptr) || written == 0) {
                DeleteFileW(tmp_path.c_str());
                return false;
            }
            off += written;
        }
        FlushFileBuffers(fh.get());
    }

    // Re-check target (reparse + hardlink) immediately before atomic swap.
    {
        HANDLE raw_tgt = CreateFileW(
            target_path.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (raw_tgt != INVALID_HANDLE_VALUE) {
            seb::nt::NtHandle tgt_h(raw_tgt);
            BY_HANDLE_FILE_INFORMATION tfi{};
            bool bad = !GetFileInformationByHandle(tgt_h.get(), &tfi) ||
                       (tfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                       tfi.nNumberOfLinks != 1;
            if (bad) {
                DeleteFileW(tmp_path.c_str());
                return false;
            }
        }
    }
    if (is_reparse_point_w(target_path.c_str()) ||
        !MoveFileExW(tmp_path.c_str(), target_path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp_path.c_str());
        return false;
    }
    return true;
}

static void ensure_secure_profile_dir_w(const std::wstring& dir, PSID user_sid) {
    if (is_reparse_point_w(dir.c_str())) {
        throw std::runtime_error("refusing to use Chrome profile path: target is a symlink/reparse point");
    }

    LocalAclGuard acl;
    SECURITY_DESCRIPTOR sd{};
    SECURITY_ATTRIBUTES sa{};
    SECURITY_ATTRIBUTES* psa = nullptr;
    if (user_sid &&
        build_user_only_dacl(user_sid, FILE_ALL_ACCESS,
                             CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE, acl) &&
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(&sd, TRUE, acl.dacl, FALSE) &&
        SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = &sd;
        sa.bInheritHandle = FALSE;
        psa = &sa;
    }

    if (!CreateDirectoryW(dir.c_str(), psa)) {
        DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) {
            throw std::runtime_error("CreateDirectoryW(profile_dir) failed (err=" + std::to_string(err) + ")");
        }
    }

    // Open handle without following reparse points (TOCTOU-safe) and verify + tighten DACL.
    HANDLE raw_dh = CreateFileW(
        dir.c_str(),
        FILE_READ_ATTRIBUTES | WRITE_DAC | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (raw_dh == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("failed to open profile directory handle (err=" +
                                 std::to_string(GetLastError()) + ")");
    }
    seb::nt::NtHandle dh(raw_dh);

    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(dh.get(), &info) ||
        !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        throw std::runtime_error("profile directory failed reparse-point / directory verification");
    }
    wchar_t final_buf[MAX_PATH * 2]{};
    DWORD final_len = GetFinalPathNameByHandleW(
        dh.get(), final_buf, static_cast<DWORD>(std::size(final_buf)),
        VOLUME_NAME_DOS | FILE_NAME_NORMALIZED);
    if (final_len == 0 && GetLastError() == ERROR_ACCESS_DENIED) {
        // Without SeChangeNotifyPrivilege (stripped via SE_PRIVILEGE_REMOVED),
        // FILE_NAME_NORMALIZED can fail with ERROR_ACCESS_DENIED; fall back to FILE_NAME_OPENED.
        final_len = GetFinalPathNameByHandleW(
            dh.get(), final_buf, static_cast<DWORD>(std::size(final_buf)),
            VOLUME_NAME_DOS | FILE_NAME_OPENED);
    }
    if (final_len == 0 || final_len >= std::size(final_buf)) {
        throw std::runtime_error(
            "GetFinalPathNameByHandleW(profile_dir) failed (err=" +
            std::to_string(GetLastError()) + ", len=" + std::to_string(final_len) + ")");
    }
    if (acl.dacl) {
        DWORD sec_rc = SetSecurityInfo(
            dh.get(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, acl.dacl, nullptr);
        if (sec_rc != ERROR_SUCCESS) {
            throw std::runtime_error("SetSecurityInfo(profile_dir) failed (rc=" + std::to_string(sec_rc) + ")");
        }
    }
}

static void enable_process_mitigations(
    std::vector<std::string>& warnings,
    std::vector<uint8_t>& out_user_sid
) {
    auto warn_fail = [&](const char* name) {
        warnings.push_back(std::string(name) + " failed (err=" + std::to_string(GetLastError()) + ")");
    };

    // 0. Suppress interactive OS / WER error popups and permanently remove CWD
    //    from legacy DLL / SearchPath resolution.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (!SetDllDirectoryW(L"")) {
        warn_fail("SetDllDirectoryW");
    }
    if (!SetSearchPathMode(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT)) {
        warn_fail("SetSearchPathMode");
    }

    // 1. Block runtime dynamic code generation / VirtualProtect PAGE_EXECUTE_* (ACG)
    //    and explicitly forbid thread opt-out and remote downgrade (NtSetInformationProcess 0x34).
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dcp{};
    dcp.ProhibitDynamicCode = 1;
    dcp.AllowThreadOptOut = 0;
    dcp.AllowRemoteDowngrade = 0;
    if (!SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dcp, sizeof(dcp))) {
        warn_fail("ProcessDynamicCodePolicy");
    }

    // 2. Raise an exception immediately if an invalid or double-closed HANDLE is used
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY shcp{};
    shcp.RaiseExceptionOnInvalidHandleReference = 1;
    shcp.HandleExceptionsPermanentlyEnabled = 1;
    if (!SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &shcp, sizeof(shcp))) {
        warn_fail("ProcessStrictHandleCheckPolicy");
    }

    // 3. Block loading DLLs from remote network shares or untrusted low-integrity folders,
    //    and force System32 to be searched before the application directory.
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY ilp{};
    ilp.NoRemoteImages = 1;
    ilp.NoLowMandatoryLabelImages = 1;
    ilp.PreferSystem32Images = 1;
    if (!SetProcessMitigationPolicy(ProcessImageLoadPolicy, &ilp, sizeof(ilp))) {
        warn_fail("ProcessImageLoadPolicy");
    }

    // 4. Disable legacy Win32 extension points (AppInit_DLLs, global hooks)
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY epdp{};
    epdp.DisableExtensionPoints = 1;
    if (!SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &epdp, sizeof(epdp))) {
        warn_fail("ProcessExtensionPointDisablePolicy");
    }

    // 5. Require all dynamically loaded DLLs to be Microsoft-signed (safe because
    //    seb_keys.exe is statically linked with the MSVC /MT runtime).
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY bsp{};
    bsp.MicrosoftSignedOnly = 1;
    bsp.AuditMicrosoftSignedOnly = 0; // Enforce, do not merely audit.
    if (!SetProcessMitigationPolicy(ProcessSignaturePolicy, &bsp, sizeof(bsp))) {
        warn_fail("ProcessSignaturePolicy");
    }

    // 6. Strict Control Flow Guard + export suppression (+ XFG when supported by OS/toolchain).
    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfgp{};
    cfgp.EnableControlFlowGuard = 1;
    cfgp.StrictMode = 1;
    cfgp.EnableExportSuppression = 1;
    cfgp.EnableXfg = 1;
    if (!SetProcessMitigationPolicy(ProcessControlFlowGuardPolicy, &cfgp, sizeof(cfgp))) {
        cfgp.EnableXfg = 0;
        if (!SetProcessMitigationPolicy(ProcessControlFlowGuardPolicy, &cfgp, sizeof(cfgp))) {
            cfgp.EnableExportSuppression = 0;
            if (!SetProcessMitigationPolicy(ProcessControlFlowGuardPolicy, &cfgp, sizeof(cfgp))) {
                const DWORD err = GetLastError();
                if (err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_PARAMETER) {
                    warn_fail("ProcessControlFlowGuardPolicy");
                }
            }
        }
    }

    // 7. Block loading untrusted non-system fonts
    PROCESS_MITIGATION_FONT_DISABLE_POLICY fdp{};
    fdp.DisableNonSystemFonts = 1;
    if (!SetProcessMitigationPolicy(ProcessFontDisablePolicy, &fdp, sizeof(fdp))) {
        warn_fail("ProcessFontDisablePolicy");
    }

    // 8. Block NTFS junction / symlink redirection when loading images (Windows 11+).
    PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY rtp{};
    rtp.EnforceRedirectionTrust = 1;
    if (!SetProcessMitigationPolicy(ProcessRedirectionTrustPolicy, &rtp, sizeof(rtp))) {
        const DWORD err = GetLastError();
        if (err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_PARAMETER) {
            warn_fail("ProcessRedirectionTrustPolicy");
        }
    }

    // 9. Strict CET shadow stack when the CPU/OS reports an active user shadow stack.
    PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY uss{};
    if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessUserShadowStackPolicy, &uss, sizeof(uss))) {
        if (uss.EnableUserShadowStack) {
            uss.EnableUserShadowStackStrictMode = 1;
            uss.BlockNonCetBinaries = 1;
            uss.SetContextIpValidation = 1;
            uss.CetDynamicApisOutOfProcOnly = 1;
            if (!SetProcessMitigationPolicy(ProcessUserShadowStackPolicy, &uss, sizeof(uss))) {
                uss.EnableUserShadowStackStrictMode = 0;
                if (!SetProcessMitigationPolicy(ProcessUserShadowStackPolicy, &uss, sizeof(uss))) {
                    warn_fail("ProcessUserShadowStackPolicy");
                }
            }
        }
    }

    // 10. Side-channel isolation for secrets in memory.
    PROCESS_MITIGATION_SIDE_CHANNEL_ISOLATION_POLICY scp{};
    scp.SmtBranchTargetIsolation = 1;
    scp.IsolateSecurityDomain = 1;
    scp.DisablePageCombine = 1;
    scp.SpeculativeStoreBypassDisable = 1;
    scp.RestrictCoreSharing = 1;
    if (!SetProcessMitigationPolicy(ProcessSideChannelIsolationPolicy, &scp, sizeof(scp))) {
        scp.RestrictCoreSharing = 0;
        if (!SetProcessMitigationPolicy(ProcessSideChannelIsolationPolicy, &scp, sizeof(scp))) {
            const DWORD err = GetLastError();
            if (err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_PARAMETER) {
                warn_fail("ProcessSideChannelIsolationPolicy");
            }
        }
    }

    // Note: DisallowWin32kSystemCalls is intentionally applied in
    // enable_win32k_disable_mitigation() (key-printing mode) or post-launch in
    // cdp.hpp (--launch mode), because Windows inherits ProcessSystemCallDisablePolicy
    // across CreateProcessW and breaks Chrome's main browser process.

    // Note: High-entropy ASLR is enforced at image load via PE flags
    // (/DYNAMICBASE /HIGHENTROPYVA); ProcessASLRPolicy is invalid post-init.

    // 11. Terminate immediately on Windows heap metadata corruption
    if (!HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0)) {
        warn_fail("HeapEnableTerminationOnCorruption");
    }

    // 12. Restrict dynamic DLL search path to System32 only
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        warn_fail("SetDefaultDllDirectories");
    }

    // 13. Permanently remove all token privileges and restrict Process + Main Thread DACLs
    //     to strip VM_READ/WRITE/DUP_HANDLE and THREAD_GET/SET_CONTEXT from external
    //     non-elevated processes.
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &tok)) {
        warn_fail("OpenProcessToken");
        return;
    }
    seb::nt::NtHandle tok_h(tok);

    strip_all_privileges_permanently(tok_h.get(), warnings);

    out_user_sid = get_token_user_sid_bytes(tok_h.get(), &warnings);
    if (out_user_sid.empty()) return;
    PSID user_sid = out_user_sid.data();

    LocalAclGuard proc_acl;
    DWORD acl_rc = ERROR_SUCCESS;
    if (!build_user_only_dacl(
            user_sid,
            PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            NO_INHERITANCE,
            proc_acl,
            &acl_rc)) {
        warnings.push_back("SetEntriesInAclW failed (rc=" + std::to_string(acl_rc) + ")");
        return;
    }
    DWORD sec_rc = SetSecurityInfo(
        GetCurrentProcess(), SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, proc_acl.dacl, nullptr);
    if (sec_rc != ERROR_SUCCESS) {
        warnings.push_back("SetSecurityInfo(process) failed (rc=" + std::to_string(sec_rc) + ")");
    }

    harden_thread_dacl(GetCurrentThread(), user_sid, &warnings);
}

static void enable_win32k_disable_mitigation(std::vector<std::string>& warnings) {
    // Disallow Win32k and FSCTL system calls in this process. Deferred in --launch mode
    // until after CreateProcessW (inside cdp.hpp) so Chrome does not inherit it.
    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY scdp{};
    scdp.DisallowWin32kSystemCalls = 1;
    scdp.DisallowFsctlSystemCalls = 1;
    if (!SetProcessMitigationPolicy(ProcessSystemCallDisablePolicy, &scdp, sizeof(scdp))) {
        scdp.DisallowFsctlSystemCalls = 0;
        if (!SetProcessMitigationPolicy(ProcessSystemCallDisablePolicy, &scdp, sizeof(scdp))) {
            const DWORD err = GetLastError();
            if (err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_PARAMETER) {
                warnings.push_back("ProcessSystemCallDisablePolicy failed (err=" + std::to_string(err) + ")");
            }
        }
    }
}

static void enable_child_process_mitigation(std::vector<std::string>& warnings) {
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY cpp{};
    cpp.NoChildProcessCreation = 1;
    if (!SetProcessMitigationPolicy(ProcessChildProcessPolicy, &cpp, sizeof(cpp))) {
        const DWORD err = GetLastError();
        if (err != ERROR_NOT_SUPPORTED && err != ERROR_INVALID_PARAMETER) {
            warnings.push_back("ProcessChildProcessPolicy failed (err=" + std::to_string(err) + ")");
        }
    }
}

static void enable_self_job_lockdown(std::vector<std::string>& warnings) {
    // In key-printing mode, bind this process to a one-process job and remove
    // all external UI hooks. This prevents accidental shelling out and makes
    // any unhandled exception terminate the whole process tree immediately.
    seb::nt::NtHandle job(CreateJobObjectW(nullptr, nullptr));
    if (!job) {
        warnings.push_back("CreateJobObjectW failed (err=" + std::to_string(GetLastError()) + ")");
        return;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    if (!SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        warnings.push_back("SetInformationJobObject(extended) failed (err=" + std::to_string(GetLastError()) + ")");
        return;
    }

    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_ALL;
    if (!SetInformationJobObject(job.get(), JobObjectBasicUIRestrictions, &ui, sizeof(ui))) {
        warnings.push_back("SetInformationJobObject(ui) failed (err=" + std::to_string(GetLastError()) + ")");
    }

    if (!AssignProcessToJobObject(job.get(), GetCurrentProcess())) {
        warnings.push_back("AssignProcessToJobObject failed (err=" + std::to_string(GetLastError()) + ")");
    }
}

// Verifies that neither an inherited mitigation policy nor an enclosing Job Object
// will block spawning Chrome (or break its UI process via Win32k inheritance).
static std::optional<std::string> check_child_process_blockers() {
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY cpp{};
    if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessChildProcessPolicy, &cpp, sizeof(cpp)) &&
        cpp.NoChildProcessCreation) {
        return "ProcessChildProcessPolicy (NoChildProcessCreation=1) is active on this process";
    }

    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY scdp{};
    if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSystemCallDisablePolicy, &scdp, sizeof(scdp)) &&
        scdp.DisallowWin32kSystemCalls) {
        return "ProcessSystemCallDisablePolicy (DisallowWin32kSystemCalls=1) is active and would be inherited by Chrome";
    }

    BOOL in_job = FALSE;
    if (IsProcessInJob(GetCurrentProcess(), nullptr, &in_job) && in_job) {
        JOBOBJECT_BASIC_LIMIT_INFORMATION jli{};
        if (QueryInformationJobObject(nullptr, JobObjectBasicLimitInformation, &jli, sizeof(jli), nullptr)) {
            const bool active_limit = (jli.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0;
            const bool can_breakaway = (jli.LimitFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK |
                                                          JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)) != 0;
            if (active_limit && jli.ActiveProcessLimit <= 1 && !can_breakaway) {
                return "Process is inside a Job Object with ActiveProcessLimit=" +
                       std::to_string(jli.ActiveProcessLimit) + " and no breakaway permission";
            }
        }
    }
    return std::nullopt;
}

static void diagnose_launch_error(const std::exception& ex, DWORD last_err, bool verbose) {
    std::cerr << seb::ansi::err(seb::ansi::kBold) << seb::ansi::err(seb::ansi::kBrightRed)
              << "launch error: " << seb::ansi::err(seb::ansi::kReset) << ex.what() << "\n";

    if (auto blocker = check_child_process_blockers()) {
        std::cerr << seb::ansi::err(seb::ansi::kBrightRed) << "[mitigation] DIAGNOSIS: "
                  << seb::ansi::err(seb::ansi::kReset) << *blocker << "\n";
    }

    if (last_err == ERROR_ACCESS_DENIED) {
        std::cerr << "[mitigation] HINT: last Win32 error was ERROR_ACCESS_DENIED (5) — "
                     "check NoChildProcessCreation, DisallowWin32kSystemCalls (avoid ShellExecuteW/COM), "
                     "or executable ACL/AV.\n";
    } else if (last_err == ERROR_NOT_ENOUGH_QUOTA) {
        std::cerr << "[mitigation] HINT: last Win32 error was ERROR_NOT_ENOUGH_QUOTA (1816) — "
                     "typically caused by a Job Object ActiveProcessLimit.\n";
    } else if (last_err == ERROR_INVALID_IMAGE_HASH) {
        std::cerr << "[mitigation] HINT: last Win32 error was ERROR_INVALID_IMAGE_HASH (577) — "
                     "MicrosoftSignedOnly blocked loading an unsigned/non-MS DLL.\n";
    }

    if (verbose) {
        PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY scdp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSystemCallDisablePolicy, &scdp, sizeof(scdp)) &&
            scdp.DisallowWin32kSystemCalls) {
            std::cerr << "[mitigation] NOTE: DisallowWin32kSystemCalls=1 is active "
                         "(CreateProcessW works, ShellExecuteW/user32/gdi32 will fail).\n";
        }
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY bsp{};
        if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSignaturePolicy, &bsp, sizeof(bsp)) &&
            bsp.MicrosoftSignedOnly) {
            std::cerr << "[mitigation] NOTE: MicrosoftSignedOnly=1 is active "
                         "(only Microsoft-signed DLLs can load in this process).\n";
        }
        std::cerr << "[mitigation] TIP: Check OS mitigation blocks with:\n"
                  << "  Get-WinEvent -LogName 'Microsoft-Windows-Security-Mitigations/KernelMode' -MaxEvents 10\n";
    }
}

static std::pair<uint64_t, uint64_t> file_mtime_and_size_w(const wchar_t* p) {
    uint64_t unix_ns = 0, sz = 0;
    if (!seb::nt::nt_stat_w(p, unix_ns, sz)) {
        throw std::runtime_error("failed to stat " + seb::win::wide_to_utf8(p));
    }
    return {unix_ns, sz};
}

static std::wstring full_path_w(const wchar_t* p) {
    wchar_t stack_buf[MAX_PATH];
    DWORD written = GetFullPathNameW(p, MAX_PATH, stack_buf, nullptr);
    if (written > 0 && written < MAX_PATH) {
        return std::wstring(stack_buf, written);
    }
    if (written == 0) return p;
    std::wstring out(written, L'\0');
    DWORD w2 = GetFullPathNameW(p, written, out.data(), nullptr);
    if (w2 == 0 || w2 >= written) return p;
    out.resize(w2);
    return out;
}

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
    "  --allow-unsigned-seb     Skip Authenticode check on SEB binaries\n"
    "  --allow-unsafe-browser-args Allow restricted Chrome flags in --browser-arg\n"
#ifndef NDEBUG
    "  --no-mitigations         Disable process hardening mitigations (debug build)\n"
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
        std::cerr << "hint: run with --clear-cache or --no-cache to bypass cached data\n";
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

static std::vector<uint8_t> read_seb_file_secure_w(const wchar_t* path, uint64_t max_bytes = 64ULL * 1024 * 1024) {
    HANDLE raw_fh = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (raw_fh == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("failed to open input file (err=" + std::to_string(GetLastError()) + ")");
    }
    seb::nt::NtHandle fh(raw_fh);
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(fh.get(), &fi) ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        fi.nNumberOfLinks != 1) {
        throw std::runtime_error("input file failed reparse-point / hardlink verification");
    }
    uint64_t fsz = (static_cast<uint64_t>(fi.nFileSizeHigh) << 32) | fi.nFileSizeLow;
    if (fsz == 0 || fsz > max_bytes) {
        throw std::runtime_error("input file size out of range");
    }
    std::vector<uint8_t> out(static_cast<size_t>(fsz));
    size_t off = 0;
    while (off < out.size()) {
        DWORD chunk = static_cast<DWORD>((std::min<size_t>)(out.size() - off, 0x40000000ULL));
        DWORD got = 0;
        if (!ReadFile(fh.get(), out.data() + off, chunk, &got, nullptr) || got == 0) {
            throw std::runtime_error("input file short read");
        }
        off += got;
    }
    return out;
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