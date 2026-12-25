#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "hardening.hpp"
#include "seb.hpp"
#include "win_nt.hpp"

#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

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

