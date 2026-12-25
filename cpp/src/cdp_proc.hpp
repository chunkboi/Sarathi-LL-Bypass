#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include "ansi.hpp"
#include "win_nt.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace seb::cdp {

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


} // namespace seb::cdp
