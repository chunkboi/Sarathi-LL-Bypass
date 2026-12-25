#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "ansi.hpp"
#include "win_crypto.hpp"
#include "win_nt.hpp"

#include <windows.h>
#include <aclapi.h>

#include <cstdint>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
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

