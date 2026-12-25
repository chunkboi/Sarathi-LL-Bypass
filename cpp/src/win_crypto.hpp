#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "win_nt.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <winver.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef BCRYPT_HASH_REUSABLE_FLAG
#define BCRYPT_HASH_REUSABLE_FLAG 0x00000020
#endif

namespace seb::win {

using WinHandle = nt::NtHandle;
using MappedFile = nt::NtMappedFile;

inline void wipe_bytes(void* ptr, size_t len) noexcept {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}

inline void wipe_string(std::string& s) noexcept {
    if (s.capacity() > 0) {
        s.resize(s.capacity(), '\0');
        SecureZeroMemory(s.data(), s.size());
    }
    s.clear();
}

inline void wipe_vector(std::vector<uint8_t>& v) noexcept {
    if (v.capacity() > 0) {
        v.resize(v.capacity(), 0);
        SecureZeroMemory(v.data(), v.size());
    }
    v.clear();
}

struct SecureZeroGuard {
    void* ptr = nullptr;
    size_t len = 0;

    SecureZeroGuard() = default;
    SecureZeroGuard(void* p, size_t n) noexcept : ptr(p), len(n) {}
    ~SecureZeroGuard() { wipe_bytes(ptr, len); }
    SecureZeroGuard(const SecureZeroGuard&) = delete;
    SecureZeroGuard& operator=(const SecureZeroGuard&) = delete;
};

struct SecureVectorGuard {
    std::vector<uint8_t>& ref;
    explicit SecureVectorGuard(std::vector<uint8_t>& v) noexcept : ref(v) {}
    ~SecureVectorGuard() { wipe_vector(ref); }
    SecureVectorGuard(const SecureVectorGuard&) = delete;
    SecureVectorGuard& operator=(const SecureVectorGuard&) = delete;
};

// Cryptographically random lowercase hex string via Windows CNG.
[[nodiscard]] inline std::string random_hex(size_t num_bytes) {
    if (num_bytes == 0) return {};
    std::vector<uint8_t> buf(num_bytes);
    SecureZeroGuard g(buf.data(), buf.size());
    NTSTATUS st = BCryptGenRandom(
        nullptr, buf.data(), static_cast<ULONG>(buf.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != 0) throw std::runtime_error("BCryptGenRandom failed");
    std::string out(num_bytes * 2, '\0');
    static constexpr char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < num_bytes; ++i) {
        out[i * 2] = kHex[(buf[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[buf[i] & 0xF];
    }
    return out;
}

// Registers a memory range to be excluded from Windows Error Reporting crash minidumps.
struct WerExcludeGuard {
    const void* ptr = nullptr;
    bool registered = false;

    using RegFn = HRESULT(WINAPI*)(const void*, DWORD);
    using UnregFn = HRESULT(WINAPI*)(const void*);

    WerExcludeGuard() = default;
    WerExcludeGuard(const void* p, size_t len) noexcept : ptr(p) {
        if (!p || len == 0 || len > (std::numeric_limits<DWORD>::max)()) return;
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (!k32) return;
        auto fn = reinterpret_cast<RegFn>(GetProcAddress(k32, "WerRegisterExcludedMemoryBlock"));
        if (fn && SUCCEEDED(fn(p, static_cast<DWORD>(len)))) {
            registered = true;
        }
    }
    ~WerExcludeGuard() { reset(); }
    void reset() noexcept {
        if (registered && ptr) {
            if (HMODULE k32 = GetModuleHandleW(L"kernel32.dll")) {
                auto fn = reinterpret_cast<UnregFn>(GetProcAddress(k32, "WerUnregisterExcludedMemoryBlock"));
                if (fn) (void)fn(ptr);
            }
            registered = false;
        }
        ptr = nullptr;
    }
    WerExcludeGuard(const WerExcludeGuard&) = delete;
    WerExcludeGuard& operator=(const WerExcludeGuard&) = delete;
};

// Page-isolated RAM-pinned buffer bracketed by PAGE_NOACCESS guard pages and excluded from WER minidumps.
struct GuardedSecretBuffer {
    uint8_t* base = nullptr;
    uint8_t* data_ptr = nullptr;
    size_t size_ = 0;
    size_t usable_size_ = 0;
    size_t total_size_ = 0;
    bool locked_ = false;
    WerExcludeGuard wer_;

    GuardedSecretBuffer() = default;
    explicit GuardedSecretBuffer(size_t n) : size_(n) {
        if (n == 0) return;
        static const size_t page_sz = [] {
            SYSTEM_INFO si{};
            GetSystemInfo(&si);
            return si.dwPageSize ? static_cast<size_t>(si.dwPageSize) : size_t(4096);
        }();
        usable_size_ = ((n + page_sz - 1) / page_sz) * page_sz;
        total_size_ = page_sz + usable_size_ + page_sz;
        base = static_cast<uint8_t*>(VirtualAlloc(nullptr, total_size_, MEM_RESERVE, PAGE_NOACCESS));
        if (!base) throw std::bad_alloc();
        data_ptr = static_cast<uint8_t*>(VirtualAlloc(base + page_sz, usable_size_, MEM_COMMIT, PAGE_READWRITE));
        if (!data_ptr) {
            VirtualFree(base, 0, MEM_RELEASE);
            base = nullptr;
            throw std::bad_alloc();
        }
        locked_ = (VirtualLock(data_ptr, usable_size_) != 0);
        // Construct WER exclusion in place.
        new (&wer_) WerExcludeGuard(data_ptr, usable_size_);
    }
    ~GuardedSecretBuffer() { reset(); }
    void reset() noexcept {
        wer_.reset();
        if (data_ptr) {
            SecureZeroMemory(data_ptr, usable_size_);
            if (locked_) VirtualUnlock(data_ptr, usable_size_);
            locked_ = false;
            data_ptr = nullptr;
        }
        if (base) {
            VirtualFree(base, 0, MEM_RELEASE);
            base = nullptr;
        }
        size_ = usable_size_ = total_size_ = 0;
    }
    GuardedSecretBuffer(const GuardedSecretBuffer&) = delete;
    GuardedSecretBuffer& operator=(const GuardedSecretBuffer&) = delete;
    uint8_t* data() noexcept { return data_ptr; }
    const uint8_t* data() const noexcept { return data_ptr; }
    size_t size() const noexcept { return size_; }
    std::string_view as_string_view() const noexcept {
        return data_ptr ? std::string_view(reinterpret_cast<const char*>(data_ptr), size_) : std::string_view{};
    }
};

// App-specific DPAPI entropy prevents cross-purpose blob swapping under the same user account.
inline constexpr uint8_t kDpapiCacheEntropy[] = "seb_keys::dpapi_cache::v2.1::entropy";

// Per-user DPAPI sealing/unsealing for local cache integrity binding.
[[nodiscard]] inline std::vector<uint8_t> dpapi_protect(const uint8_t* data, size_t len) {
    if (len > (std::numeric_limits<DWORD>::max)()) {
        throw std::runtime_error("dpapi_protect input too large");
    }
    DATA_BLOB in_blob{};
    in_blob.cbData = static_cast<DWORD>(len);
    in_blob.pbData = const_cast<BYTE*>(data);
    DATA_BLOB entropy{};
    entropy.cbData = static_cast<DWORD>(sizeof(kDpapiCacheEntropy) - 1);
    entropy.pbData = const_cast<BYTE*>(kDpapiCacheEntropy);
    DATA_BLOB out_blob{};
    if (!CryptProtectData(&in_blob, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        throw std::runtime_error("CryptProtectData failed (err=" + std::to_string(GetLastError()) + ")");
    }
    std::vector<uint8_t> out(out_blob.pbData, out_blob.pbData + out_blob.cbData);
    LocalFree(out_blob.pbData);
    return out;
}

[[nodiscard]] inline std::vector<uint8_t> dpapi_unprotect(const uint8_t* data, size_t len) {
    if (len > (std::numeric_limits<DWORD>::max)()) {
        throw std::runtime_error("dpapi_unprotect input too large");
    }
    DATA_BLOB in_blob{};
    in_blob.cbData = static_cast<DWORD>(len);
    in_blob.pbData = const_cast<BYTE*>(data);
    DATA_BLOB entropy{};
    entropy.cbData = static_cast<DWORD>(sizeof(kDpapiCacheEntropy) - 1);
    entropy.pbData = const_cast<BYTE*>(kDpapiCacheEntropy);
    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        throw std::runtime_error("CryptUnprotectData failed (err=" + std::to_string(GetLastError()) + ")");
    }
    std::vector<uint8_t> out(out_blob.pbData, out_blob.pbData + out_blob.cbData);
    SecureZeroMemory(out_blob.pbData, out_blob.cbData);
    LocalFree(out_blob.pbData);
    return out;
}

[[nodiscard]] inline std::vector<uint8_t> read_file_bytes_w(const wchar_t* path) {
    return nt::nt_read_file_bytes_w(path);
}

[[nodiscard]] inline bool write_file_bytes_w(const wchar_t* path, const void* data, size_t len) {
    return nt::nt_write_file_bytes_w(path, data, len);
}

[[nodiscard]] inline std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    if (s.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) {
        throw std::runtime_error("utf8_to_wide input too large");
    }
    bool all_ascii = true;
    for (char ch : s) {
        if (static_cast<unsigned char>(ch) >= 0x80) { all_ascii = false; break; }
    }
    if (all_ascii) {
        std::wstring out;
        out.resize_and_overwrite(s.size(), [s](wchar_t* dst, size_t n) noexcept {
            for (size_t i = 0; i < n; ++i) dst[i] = static_cast<wchar_t>(static_cast<unsigned char>(s[i]));
            return n;
        });
        return out;
    }
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) throw std::runtime_error("MultiByteToWideChar size failed");
    std::wstring out(static_cast<size_t>(len), L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len) <= 0) {
        throw std::runtime_error("MultiByteToWideChar convert failed");
    }
    return out;
}

[[nodiscard]] inline std::string wide_to_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    if (w.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) {
        throw std::runtime_error("wide_to_utf8 input too large");
    }
    bool all_ascii = true;
    for (wchar_t wc : w) {
        if (static_cast<uint16_t>(wc) >= 0x80u) { all_ascii = false; break; }
    }
    if (all_ascii) {
        std::string out;
        out.resize_and_overwrite(w.size(), [w](char* dst, size_t n) noexcept {
            for (size_t i = 0; i < n; ++i) dst[i] = static_cast<char>(static_cast<uint16_t>(w[i]));
            return n;
        });
        return out;
    }
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) throw std::runtime_error("WideCharToMultiByte size failed");
    std::string out(static_cast<size_t>(len), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr) <= 0) {
        throw std::runtime_error("WideCharToMultiByte convert failed");
    }
    return out;
}

inline constexpr std::array<uint16_t, 256> make_hex_lut() {
    std::array<uint16_t, 256> lut{};
    constexpr char H[] = "0123456789abcdef";
    for (size_t i = 0; i < 256; ++i) {
        uint16_t lo = static_cast<uint8_t>(H[i >> 4]);
        uint16_t hi = static_cast<uint8_t>(H[i & 0x0F]);
        lut[i] = static_cast<uint16_t>(lo | (hi << 8));
    }
    return lut;
}

inline constexpr std::array<uint16_t, 256> HEX_LUT = make_hex_lut();

inline void hex_lower_into(const uint8_t* data, size_t len, char* dst) noexcept {
    // Write two bytes per input byte. The explicit shifts avoid the
    // unaligned/aliasing uint16_t stores the previous implementation used.
    for (size_t i = 0; i < len; ++i) {
        const uint16_t v = HEX_LUT[data[i]];
        dst[i * 2] = static_cast<char>(v & 0xFF);
        dst[i * 2 + 1] = static_cast<char>(v >> 8);
    }
}

inline std::string hex_lower(const uint8_t* data, size_t len) {
    std::string out;
    out.resize_and_overwrite(len * 2, [data, len](char* dst, size_t) noexcept {
        hex_lower_into(data, len, dst);
        return len * 2;
    });
    return out;
}

inline std::string hex_lower(const std::vector<uint8_t>& v) {
    return hex_lower(v.data(), v.size());
}

namespace detail {
struct AlgHandle {
    BCRYPT_ALG_HANDLE h = nullptr;
    DWORD obj_len = 0;
    AlgHandle(LPCWSTR alg_id, ULONG flags = 0) {
        if (BCryptOpenAlgorithmProvider(&h, alg_id, nullptr, flags) != 0) {
            h = nullptr;
            return;
        }
        DWORD res = 0;
        if (BCryptGetProperty(h, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &res, 0) != 0) {
            obj_len = 512;
        }
    }
    ~AlgHandle() {
        if (h) BCryptCloseAlgorithmProvider(h, 0);
    }
    AlgHandle(const AlgHandle&) = delete;
    AlgHandle& operator=(const AlgHandle&) = delete;
};

inline BCRYPT_ALG_HANDLE hmac_sha256_alg() {
    static AlgHandle a(BCRYPT_SHA256_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!a.h) throw std::runtime_error("BCryptOpenAlgorithmProvider HMAC-SHA256 failed");
    return a.h;
}

inline BCRYPT_ALG_HANDLE hmac_sha1_alg() {
    static AlgHandle a(BCRYPT_SHA1_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!a.h) throw std::runtime_error("BCryptOpenAlgorithmProvider HMAC-SHA1 failed");
    return a.h;
}

struct BCryptKeyGuard {
    BCRYPT_KEY_HANDLE h = nullptr;
    BCryptKeyGuard() = default;
    ~BCryptKeyGuard() {
        if (h) BCryptDestroyKey(h);
    }
    BCryptKeyGuard(const BCryptKeyGuard&) = delete;
    BCryptKeyGuard& operator=(const BCryptKeyGuard&) = delete;
};

inline BCRYPT_ALG_HANDLE aes_cbc_alg() {
    static struct AesInit {
        BCRYPT_ALG_HANDLE h = nullptr;
        AesInit() {
            if (BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, nullptr, 0) == 0) {
                if (BCryptSetProperty(
                        h, BCRYPT_CHAINING_MODE,
                        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)),
                        static_cast<ULONG>((wcslen(BCRYPT_CHAIN_MODE_CBC) + 1) * sizeof(wchar_t)),
                        0) != 0) {
                    BCryptCloseAlgorithmProvider(h, 0);
                    h = nullptr;
                }
            }
        }
        ~AesInit() {
            if (h) BCryptCloseAlgorithmProvider(h, 0);
        }
    } a;
    if (!a.h) throw std::runtime_error("BCryptOpenAlgorithmProvider AES-CBC failed");
    return a.h;
}

inline const AlgHandle& sha256_alg_info() {
    static AlgHandle a(BCRYPT_SHA256_ALGORITHM, BCRYPT_HASH_REUSABLE_FLAG);
    if (!a.h) throw std::runtime_error("BCryptOpenAlgorithmProvider SHA256 failed");
    return a;
}

inline BCRYPT_ALG_HANDLE sha256_alg() {
    return sha256_alg_info().h;
}

struct ReusableSha256 {
    std::vector<uint8_t> obj;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    ReusableSha256() {
        const auto& info = sha256_alg_info();
        obj.resize(info.obj_len);
        if (BCryptCreateHash(info.h, &hHash, obj.data(), static_cast<ULONG>(obj.size()), nullptr, 0, BCRYPT_HASH_REUSABLE_FLAG) != 0) {
            hHash = nullptr;
        }
    }
    ~ReusableSha256() {
        if (hHash) BCryptDestroyHash(hHash);
    }
};

inline BCRYPT_HASH_HANDLE thread_sha256_handle() {
    thread_local ReusableSha256 tls;
    if (!tls.hHash) throw std::runtime_error("BCryptCreateHash reusable SHA256 failed");
    return tls.hHash;
}

inline const AlgHandle& sha1_alg_info() {
    static AlgHandle a(BCRYPT_SHA1_ALGORITHM, BCRYPT_HASH_REUSABLE_FLAG);
    if (!a.h) throw std::runtime_error("BCryptOpenAlgorithmProvider SHA1 failed");
    return a;
}

inline BCRYPT_ALG_HANDLE sha1_alg() {
    return sha1_alg_info().h;
}

struct ReusableSha1 {
    std::vector<uint8_t> obj;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    ReusableSha1() {
        const auto& info = sha1_alg_info();
        obj.resize(info.obj_len);
        if (BCryptCreateHash(info.h, &hHash, obj.data(), static_cast<ULONG>(obj.size()), nullptr, 0, BCRYPT_HASH_REUSABLE_FLAG) != 0) {
            hHash = nullptr;
        }
    }
    ~ReusableSha1() {
        if (hHash) BCryptDestroyHash(hHash);
    }
};

inline BCRYPT_HASH_HANDLE thread_sha1_handle() {
    thread_local ReusableSha1 tls;
    if (!tls.hHash) throw std::runtime_error("BCryptCreateHash reusable SHA1 failed");
    return tls.hHash;
}

struct BCryptHashGuard {
    BCRYPT_HASH_HANDLE h = nullptr;
    BCryptHashGuard() = default;
    ~BCryptHashGuard() {
        if (h) BCryptDestroyHash(h);
    }
    BCryptHashGuard(const BCryptHashGuard&) = delete;
    BCryptHashGuard& operator=(const BCryptHashGuard&) = delete;
};
} // namespace detail

[[nodiscard]] inline std::array<uint8_t, 20> sha1_raw(const uint8_t* data, size_t len) {
    BCRYPT_HASH_HANDLE hHash = detail::thread_sha1_handle();
    std::array<uint8_t, 20> out{};
    NTSTATUS st = 0;
    if (len > 0) {
        if (!data) throw std::runtime_error("null SHA1 input");
        size_t off = 0;
        while (off < len) {
            ULONG chunk = static_cast<ULONG>((std::min<size_t>)(len - off, 0x40000000ULL));
            st = BCryptHashData(hHash, const_cast<PUCHAR>(data + off), chunk, 0);
            if (st != 0) break;
            off += chunk;
        }
    }
    NTSTATUS fst = BCryptFinishHash(hHash, out.data(), 20, 0);
    if (st != 0 || fst != 0) throw std::runtime_error("BCryptHash SHA1 failed");
    return out;
}

[[nodiscard]] inline std::array<uint8_t, 32> sha256_raw(const uint8_t* data, size_t len) {
    BCRYPT_HASH_HANDLE hHash = detail::thread_sha256_handle();
    std::array<uint8_t, 32> out{};
    NTSTATUS st = 0;
    if (len > 0) {
        if (!data) throw std::runtime_error("null SHA256 input");
        size_t off = 0;
        while (off < len) {
            ULONG chunk = static_cast<ULONG>((std::min<size_t>)(len - off, 0x40000000ULL));
            st = BCryptHashData(hHash, const_cast<PUCHAR>(data + off), chunk, 0);
            if (st != 0) break;
            off += chunk;
        }
    }
    NTSTATUS fst = BCryptFinishHash(hHash, out.data(), 32, 0);
    if (fst != 0 || st != 0) throw std::runtime_error("BCryptHash SHA256 failed");
    return out;
}

inline void sha256_hex_into(const uint8_t* data, size_t len, char out_hex[64]) {
    auto digest = sha256_raw(data, len);
    hex_lower_into(digest.data(), 32, out_hex);
}

[[nodiscard]] inline std::string sha256_hex(const uint8_t* data, size_t len) {
    auto digest = sha256_raw(data, len);
    return hex_lower(digest.data(), 32);
}

[[nodiscard]] inline std::string sha256_hex(std::string_view s) {
    uint8_t dummy = 0;
    const uint8_t* ptr = s.empty() ? &dummy : reinterpret_cast<const uint8_t*>(s.data());
    return sha256_hex(ptr, s.size());
}

inline bool sha256_file_hex_buf_w(const wchar_t* path, char out_hex[64], uint64_t known_size = UINT64_MAX, bool* is_pe = nullptr) {
    if (is_pe) *is_pe = false;
    static constexpr char kEmptyHash[64] = {
        'e','3','b','0','c','4','4','2','9','8','f','c','1','c','1','4',
        '9','a','f','b','f','4','c','8','9','9','6','f','b','9','2','4',
        '2','7','a','e','4','1','e','4','6','4','9','b','9','3','4','c',
        'a','4','9','5','9','9','1','b','7','8','5','2','b','8','5','5'
    };
    if (known_size == 0) {
        std::memcpy(out_hex, kEmptyHash, 64);
        return true;
    }
    nt::NtHandle fh(nt::nt_open_read_file(path));
    if (!fh) return false;

    if (known_size == UINT64_MAX) {
        try {
            known_size = nt::nt_file_size(fh.get());
        } catch (...) {
            return false;
        }
        if (known_size == 0) {
            std::memcpy(out_hex, kEmptyHash, 64);
            return true;
        }
    }

    BCRYPT_HASH_HANDLE hHash = detail::thread_sha256_handle();
    NTSTATUS st = 0;
    if (known_size <= 524288ULL) {
        thread_local uint8_t buf[131072];
        DWORD bytes_read = 0;
        bool first_read = true;
        while (true) {
            if (!ReadFile(fh.get(), buf, sizeof(buf), &bytes_read, nullptr)) {
                st = -1;
                break;
            }
            if (bytes_read == 0) break;  // EOF
            if (first_read) {
                first_read = false;
                if (is_pe && bytes_read >= 2) {
                    *is_pe = (buf[0] == 'M' && buf[1] == 'Z');
                }
            }
            st = BCryptHashData(hHash, buf, bytes_read, 0);
            if (st != 0) break;
            if (bytes_read < sizeof(buf)) break;
        }
    } else {
        try {
            nt::NtMappedFile mf = nt::NtMappedFile::open_handle(std::move(fh), known_size);
            if (is_pe && known_size >= 2) {
                *is_pe = (mf.view[0] == 'M' && mf.view[1] == 'Z');
            }
            // Hint OS page-in for very large binaries (e.g. libcef.dll > 16 MiB).
            if (known_size > 16ULL * 1024 * 1024) {
                WIN32_MEMORY_RANGE_ENTRY entry{};
                entry.VirtualAddress = const_cast<PVOID>(static_cast<const void*>(mf.view));
                entry.NumberOfBytes = static_cast<SIZE_T>(known_size);
                (void)PrefetchVirtualMemory(GetCurrentProcess(), 1, &entry, 0);
            }
            size_t off = 0;
            size_t total = static_cast<size_t>(known_size);
            while (off < total) {
                ULONG chunk = static_cast<ULONG>((std::min<size_t>)(total - off, 0x40000000ULL));
                st = BCryptHashData(hHash, const_cast<PUCHAR>(mf.view + off), chunk, 0);
                if (st != 0) break;
                off += chunk;
            }
        } catch (...) {
            st = -1;
        }
    }

    std::array<uint8_t, 32> out{};
    NTSTATUS fst = BCryptFinishHash(hHash, out.data(), 32, 0);
    if (fst != 0 || st != 0) return false;
    hex_lower_into(out.data(), 32, out_hex);
    return true;
}

inline std::string sha256_file_hex_w(const wchar_t* path, uint64_t known_size = UINT64_MAX, bool* is_pe = nullptr) {
    char hex_buf[64];
    if (!sha256_file_hex_buf_w(path, hex_buf, known_size, is_pe)) return "";
    return std::string(hex_buf, 64);
}

inline int compare_invariant(std::string_view left, std::string_view right) {
    if (left == right) return 0;
    wchar_t wbuf_l[256], wbuf_r[256];
    std::wstring heap_l, heap_r;
    const wchar_t* pl = nullptr;
    const wchar_t* pr = nullptr;
    int ll = 0, lr = 0;

    if (!left.empty()) {
        if (left.size() < 256) {
            ll = MultiByteToWideChar(CP_UTF8, 0, left.data(), static_cast<int>(left.size()), wbuf_l, 256);
            if (ll > 0) pl = wbuf_l;
        }
        if (!pl) {
            heap_l = utf8_to_wide(left);
            pl = heap_l.data();
            ll = static_cast<int>(heap_l.size());
        }
    } else {
        pl = L"";
    }

    if (!right.empty()) {
        if (right.size() < 256) {
            lr = MultiByteToWideChar(CP_UTF8, 0, right.data(), static_cast<int>(right.size()), wbuf_r, 256);
            if (lr > 0) pr = wbuf_r;
        }
        if (!pr) {
            heap_r = utf8_to_wide(right);
            pr = heap_r.data();
            lr = static_cast<int>(heap_r.size());
        }
    } else {
        pr = L"";
    }

    int res = CompareStringEx(L"", 0, pl, ll, pr, lr, nullptr, nullptr, 0);
    if (res != 0) return res - 2;
    size_t min_len = (std::min)(left.size(), right.size());
    for (size_t i = 0; i < min_len; ++i) {
        unsigned char a = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(left[i])));
        unsigned char b = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(right[i])));
        if (a != b) return (a > b) ? 1 : -1;
    }
    return (left.size() > right.size()) - (left.size() < right.size());
}

inline bool reg_read_wstring(HKEY root, const wchar_t* subkey, const wchar_t* value_name, std::wstring& out) {
    return nt::nt_reg_read_wstring(root, subkey, value_name, out);
}

inline std::vector<std::wstring> reg_enum_subkeys(HKEY root, const wchar_t* subkey) {
    return nt::nt_reg_enum_subkeys(root, subkey);
}

[[nodiscard]] inline std::array<uint8_t, 32> hmac_sha256_raw(
    const uint8_t* key,
    size_t key_len,
    const uint8_t* data,
    size_t len
) {
    if (key_len > (std::numeric_limits<ULONG>::max)()) {
        throw std::runtime_error("HMAC key too large");
    }
    uint8_t dummy = 0;
    const uint8_t* key_ptr = (key_len == 0) ? &dummy : key;
    if (key_len > 0 && !key_ptr) throw std::runtime_error("null HMAC key");

    detail::BCryptHashGuard hg;
    if (BCryptCreateHash(
            detail::hmac_sha256_alg(), &hg.h, nullptr, 0,
            const_cast<PUCHAR>(key_ptr), static_cast<ULONG>(key_len), 0) != 0) {
        throw std::runtime_error("BCryptCreateHash HMAC-SHA256 failed");
    }
    std::array<uint8_t, 32> out{};
    NTSTATUS st = 0;
    if (len == 0) {
        st = BCryptHashData(hg.h, &dummy, 0, 0);
    } else {
        if (!data) throw std::runtime_error("null HMAC data");
        size_t off = 0;
        while (off < len) {
            ULONG chunk = static_cast<ULONG>((std::min<size_t>)(len - off, 0x40000000ULL));
            st = BCryptHashData(hg.h, const_cast<PUCHAR>(data + off), chunk, 0);
            if (st != 0) break;
            off += chunk;
        }
    }
    if (st == 0) st = BCryptFinishHash(hg.h, out.data(), 32, 0);
    if (st != 0) throw std::runtime_error("BCryptHash HMAC-SHA256 failed");
    return out;
}

[[nodiscard]] inline std::array<uint8_t, 32> pbkdf2_hmac_sha1_32(
    std::string_view password,
    const uint8_t* salt,
    size_t salt_len,
    uint64_t iterations
) {
    if (password.size() > (std::numeric_limits<ULONG>::max)() ||
        salt_len > (std::numeric_limits<ULONG>::max)()) {
        throw std::runtime_error("PBKDF2 input too large");
    }
    uint8_t dummy = 0;
    PUCHAR pw_ptr = password.empty()
        ? &dummy
        : reinterpret_cast<PUCHAR>(const_cast<char*>(password.data()));
    PUCHAR salt_ptr = (salt_len == 0) ? &dummy : const_cast<PUCHAR>(salt);
    if (salt_len > 0 && !salt_ptr) throw std::runtime_error("null PBKDF2 salt");

    std::array<uint8_t, 32> out{};
    NTSTATUS st = BCryptDeriveKeyPBKDF2(
        detail::hmac_sha1_alg(),
        pw_ptr,
        static_cast<ULONG>(password.size()),
        salt_ptr,
        static_cast<ULONG>(salt_len),
        iterations,
        out.data(),
        32,
        0);
    if (st != 0) throw std::runtime_error("BCryptDeriveKeyPBKDF2 failed");
    return out;
}

[[nodiscard]] inline std::vector<uint8_t> aes256_cbc_decrypt(
    const uint8_t* key,
    size_t key_len,
    const uint8_t* iv,
    const uint8_t* ciphertext,
    size_t ciphertext_len
) {
    if (!key || !iv || !ciphertext || key_len != 32 || ciphertext_len == 0 ||
        (ciphertext_len % 16) != 0 || ciphertext_len > (std::numeric_limits<ULONG>::max)()) {
        throw std::runtime_error("invalid AES-256-CBC parameters");
    }
    detail::BCryptKeyGuard kg;
    if (BCryptGenerateSymmetricKey(
            detail::aes_cbc_alg(), &kg.h, nullptr, 0,
            const_cast<PUCHAR>(key), static_cast<ULONG>(key_len), 0) != 0) {
        throw std::runtime_error("BCryptGenerateSymmetricKey failed");
    }

    uint8_t iv_buf[16];
    SecureZeroGuard iv_guard(iv_buf, sizeof(iv_buf));
    std::memcpy(iv_buf, iv, 16);

    std::vector<uint8_t> out(ciphertext_len);
    ULONG res_len = 0;
    NTSTATUS st = BCryptDecrypt(
        kg.h,
        const_cast<PUCHAR>(ciphertext),
        static_cast<ULONG>(ciphertext_len),
        nullptr,
        iv_buf,
        16,
        out.data(),
        static_cast<ULONG>(out.size()),
        &res_len,
        0);
    if (st != 0) {
        wipe_vector(out);
        throw std::runtime_error("BCryptDecrypt failed");
    }
    if (res_len == 0 || res_len > out.size()) {
        wipe_vector(out);
        throw std::runtime_error("empty or invalid decrypted data");
    }
    out.resize(res_len);
    uint8_t pad = out.back();
    if (pad == 0 || pad > 16 || pad > out.size()) {
        wipe_vector(out);
        throw std::runtime_error("invalid PKCS7 padding");
    }
    uint8_t bad = 0;
    for (size_t i = out.size() - pad; i < out.size(); ++i) {
        bad |= static_cast<uint8_t>(out[i] ^ pad);
    }
    if (bad != 0) {
        wipe_vector(out);
        throw std::runtime_error("invalid PKCS7 padding bytes");
    }
    const size_t pt_len = out.size() - pad;
    wipe_bytes(out.data() + pt_len, pad);
    out.resize(pt_len);
    return out;
}

[[nodiscard]] inline std::pair<std::wstring, std::string> file_metadata_w(const wchar_t* path, bool known_pe = false) {
    // Callers that already inspected the file while hashing can pass
    // known_pe=true to avoid a second open/read of the MZ header.
    if (!known_pe) {
        nt::NtHandle fh(nt::nt_open_read_file(path));
        if (!fh) return {L"", ""};
        char mz[2]{};
        DWORD got = 0;
        if (!ReadFile(fh.get(), mz, 2, &got, nullptr) || got != 2 || mz[0] != 'M' || mz[1] != 'Z') {
            return {L"", ""};
        }
    }
    DWORD dummy = 0;
    DWORD size = GetFileVersionInfoSizeW(path, &dummy);
    if (!size) return {L"", ""};

    thread_local std::vector<uint8_t> buf;
    if (buf.capacity() < 16384) buf.reserve(16384);
    if (buf.size() < size) buf.resize(size);
    if (!GetFileVersionInfoW(path, 0, size, buf.data())) return {L"", ""};

    LPVOID ptr = nullptr;
    UINT len = 0;
    std::string ver_str;
    if (VerQueryValueW(buf.data(), L"\\", &ptr, &len) && ptr && len >= sizeof(VS_FIXEDFILEINFO)) {
        VS_FIXEDFILEINFO info{};
        std::memcpy(&info, ptr, sizeof(info));
        const unsigned parts[4] = {
            static_cast<unsigned>(info.dwFileVersionMS >> 16),
            static_cast<unsigned>(info.dwFileVersionMS & 0xFFFF),
            static_cast<unsigned>(info.dwFileVersionLS >> 16),
            static_cast<unsigned>(info.dwFileVersionLS & 0xFFFF),
        };
        char vbuf[64];
        char* cur = vbuf;
        char* end = vbuf + sizeof(vbuf);
        for (size_t idx = 0; idx < 4; ++idx) {
            if (idx > 0 && cur < end) *cur++ = '.';
            auto [p, ec] = std::to_chars(cur, end, parts[idx]);
            if (ec != std::errc{}) break;
            cur = p;
        }
        ver_str.assign(vbuf, static_cast<size_t>(cur - vbuf));
    }

    std::wstring orig;
    if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", &ptr, &len) && ptr && len >= 4) {
        WORD words[2]{};
        std::memcpy(words, ptr, sizeof(words));
        constexpr wchar_t hex_w[] = L"0123456789abcdef";
        wchar_t sub[64] = L"\\StringFileInfo\\00000000\\OriginalFilename";
        // Write 8 hex digits starting at offset 16 ("\\StringFileInfo\\")
        for (int s = 0; s < 4; ++s) {
            sub[16 + s] = hex_w[(words[0] >> ((3 - s) * 4)) & 0xFu];
            sub[20 + s] = hex_w[(words[1] >> ((3 - s) * 4)) & 0xFu];
        }
        if (VerQueryValueW(buf.data(), sub, &ptr, &len) && ptr && len > 0) {
            const wchar_t* wptr = static_cast<const wchar_t*>(ptr);
            orig.assign(wptr, wcsnlen(wptr, len));
        }
    }
    return {std::move(orig), std::move(ver_str)};
}

inline size_t signer_thumbprint_buf_w(const wchar_t* path, char out_hex[40]) {
    HCERTSTORE hStore = nullptr;
    if (!CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0, nullptr, nullptr, nullptr, &hStore, nullptr, nullptr) || !hStore) {
        return 0;
    }
    size_t out_len = 0;
    PCCERT_CONTEXT ctx = CertEnumCertificatesInStore(hStore, nullptr);
    if (ctx) {
        uint8_t buf[20]{};
        DWORD sz = 20;
        if (CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, buf, &sz) && sz <= 20) {
            hex_lower_into(buf, sz, out_hex);
            out_len = static_cast<size_t>(sz) * 2;
        }
        CertFreeCertificateContext(ctx);
    }
    CertCloseStore(hStore, 0);
    return out_len;
}

inline std::string signer_thumbprint_w(const wchar_t* path) {
    char buf[40];
    size_t n = signer_thumbprint_buf_w(path, buf);
    return std::string(buf, n);
}

// Checks that a verified signer certificate has the Code Signing EKU (1.3.6.1.5.5.7.3.3)
// and belongs to ETH Zürich (CN/O = "ETH Zürich" or "ETH Zurich", C = "CH").
inline bool verify_eth_zurich_signer(PCCERT_CONTEXT cert, std::string* out_detail = nullptr) {
    if (!cert) {
        if (out_detail) *out_detail = "missing signer certificate";
        return false;
    }

    // 1. Verify Code Signing EKU (szOID_PKIX_KP_CODE_SIGNING = "1.3.6.1.5.5.7.3.3").
    DWORD eku_sz = 0;
    bool has_code_sign = false;
    if (CertGetEnhancedKeyUsage(cert, 0, nullptr, &eku_sz) && eku_sz >= sizeof(CERT_ENHKEY_USAGE)) {
        std::vector<uint8_t> eku_buf(eku_sz);
        auto* usage = reinterpret_cast<CERT_ENHKEY_USAGE*>(eku_buf.data());
        if (CertGetEnhancedKeyUsage(cert, 0, usage, &eku_sz)) {
            if (usage->cUsageIdentifier == 0) {
                has_code_sign = (GetLastError() == CRYPT_E_NOT_FOUND);
            } else {
                for (DWORD i = 0; i < usage->cUsageIdentifier; ++i) {
                    if (usage->rgpszUsageIdentifier[i] &&
                        std::strcmp(usage->rgpszUsageIdentifier[i], szOID_PKIX_KP_CODE_SIGNING) == 0) {
                        has_code_sign = true;
                        break;
                    }
                }
            }
        }
    }
    if (!has_code_sign) {
        if (out_detail) *out_detail = "missing Code Signing EKU (1.3.6.1.5.5.7.3.3)";
        return false;
    }

    // 2. Read CN, O, C from the verified leaf signer certificate.
    auto get_attr = [&](const char* oid) -> std::wstring {
        wchar_t buf[256]{};
        DWORD n = CertGetNameStringW(
            cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char*>(oid),
            buf, static_cast<DWORD>(std::size(buf)));
        return (n > 1) ? std::wstring(buf, n - 1) : std::wstring{};
    };
    std::wstring cn = get_attr(szOID_COMMON_NAME);
    std::wstring org = get_attr(szOID_ORGANIZATION_NAME);
    std::wstring country = get_attr(szOID_COUNTRY_NAME);

    auto is_eth = [](const std::wstring& s) {
        return s == L"ETH Z\u00FCrich" || s == L"ETH Zurich";
    };
    if (!is_eth(cn) || !is_eth(org) || country != L"CH") {
        if (out_detail) {
            *out_detail = "unexpected signer (CN=" + wide_to_utf8(cn) +
                          ", O=" + wide_to_utf8(org) +
                          ", C=" + wide_to_utf8(country) + ")";
        }
        return false;
    }
    if (out_detail) {
        char tp_hex[40]{};
        DWORD tp_sz = 20;
        uint8_t tp_buf[20]{};
        bool pinned = false;
        if (CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, tp_buf, &tp_sz) && tp_sz == 20) {
            hex_lower_into(tp_buf, 20, tp_hex);
            std::string_view tp(tp_hex, 40);
            pinned = (tp == "2bc82fe8e56a39f96bc6c4b91d6703a0379b76a2" ||  // SEB 3.10.0.826
                      tp == "ecac9df025f5d208f6190fc4d6f9d329576598c7");   // SEB 3.10.3.960
        }
        *out_detail = pinned ? "ETH Zurich, pinned" : "ETH Zurich, chain+EKU";
    }
    return true;
}

// Offline-friendly Authenticode signature verification via WinVerifyTrust.
// Accepts an optional pre-opened HANDLE (FILE_SHARE_READ) to eliminate TOCTOU races,
// and optionally enforces that the verified signer is ETH Zürich with Code Signing EKU.
inline bool verify_authenticode_handle_w(
    HANDLE h_file,
    const wchar_t* path,
    LONG* out_status = nullptr,
    bool require_eth_zurich = true,
    std::string* out_detail = nullptr
) {
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path;
    file_info.hFile = h_file;

    GUID policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wt{};
    wt.cbStruct = sizeof(wt);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.pFile = &file_info;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;
    wt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;

    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy_guid, &wt);
    bool ok = (status == ERROR_SUCCESS);
    if (ok && require_eth_zurich) {
        CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(wt.hWVTStateData);
        CRYPT_PROVIDER_SGNR* sgnr = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : nullptr;
        CRYPT_PROVIDER_CERT* pcert = sgnr ? WTHelperGetProvCertFromChain(sgnr, 0) : nullptr;
        ok = verify_eth_zurich_signer(pcert ? pcert->pCert : nullptr, out_detail);
        if (!ok) status = static_cast<LONG>(CERT_E_WRONG_USAGE);
    } else if (ok && out_detail) {
        *out_detail = "trusted";
    } else if (!ok && out_detail) {
        *out_detail = "WinVerifyTrust status=" + std::to_string(status);
    }

    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy_guid, &wt);
    if (out_status) *out_status = status;
    return ok;
}

inline bool verify_browser_signer_w(const wchar_t* path, std::string* out_detail = nullptr) {
    HANDLE raw = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        if (out_detail) *out_detail = "open failed err=" + std::to_string(GetLastError());
        return false;
    }
    nt::NtHandle fh(raw);
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(fh.get(), &fi) ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (out_detail) *out_detail = "reparse point rejected";
        return false;
    }

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path;
    file_info.hFile = fh.get();
    GUID policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wt{};
    wt.cbStruct = sizeof(wt);
    wt.dwUIChoice = WTD_UI_NONE;
    wt.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt.dwUnionChoice = WTD_CHOICE_FILE;
    wt.pFile = &file_info;
    wt.dwStateAction = WTD_STATEACTION_VERIFY;
    wt.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;

    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy_guid, &wt);
    bool ok = (status == ERROR_SUCCESS);
    if (ok) {
        CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(wt.hWVTStateData);
        CRYPT_PROVIDER_SGNR* sgnr = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : nullptr;
        CRYPT_PROVIDER_CERT* pcert = sgnr ? WTHelperGetProvCertFromChain(sgnr, 0) : nullptr;
        PCCERT_CONTEXT cert = pcert ? pcert->pCert : nullptr;
        if (!cert) {
            ok = false;
            if (out_detail) *out_detail = "missing signer cert";
        } else {
            wchar_t org_buf[256]{};
            DWORD n = CertGetNameStringW(
                cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char*>(szOID_ORGANIZATION_NAME),
                org_buf, static_cast<DWORD>(std::size(org_buf)));
            std::wstring org = (n > 1) ? std::wstring(org_buf, n - 1) : std::wstring{};
            if (org == L"Google LLC" || org == L"Microsoft Corporation") {
                if (out_detail) *out_detail = wide_to_utf8(org);
            } else {
                ok = false;
                if (out_detail) *out_detail = "unexpected browser signer (O=" + wide_to_utf8(org) + ")";
            }
        }
    } else if (out_detail) {
        *out_detail = "WinVerifyTrust status=" + std::to_string(status);
    }
    wt.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy_guid, &wt);
    return ok;
}

inline bool verify_authenticode_w(
    const wchar_t* path,
    LONG* out_status = nullptr,
    bool require_eth_zurich = true,
    std::string* out_detail = nullptr
) {
    HANDLE raw = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (out_status) *out_status = static_cast<LONG>(err);
        if (out_detail) *out_detail = "open failed err=" + std::to_string(err);
        return false;
    }
    nt::NtHandle fh(raw);
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(fh.get(), &fi) ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (out_status) *out_status = ERROR_ACCESS_DENIED;
        if (out_detail) *out_detail = "reparse point rejected";
        return false;
    }
    return verify_authenticode_handle_w(fh.get(), path, out_status, require_eth_zurich, out_detail);
}

// Constant-time ASCII/byte buffer equality check.
inline bool const_time_eq(std::string_view a, std::string_view b) noexcept {
    const size_t max_len = (std::max)(a.size(), b.size());
    volatile uint8_t diff = static_cast<uint8_t>(a.size() != b.size());
    for (size_t i = 0; i < max_len; ++i) {
        const uint8_t ca = (i < a.size()) ? static_cast<uint8_t>(a[i]) : 0;
        const uint8_t cb = (i < b.size()) ? static_cast<uint8_t>(b[i]) : 0;
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(ca ^ cb));
    }
    return diff == 0;
}

inline constexpr char kB64Enc[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline constexpr std::array<int8_t, 256> make_b64_dec_lut() {
    std::array<int8_t, 256> lut{};
    lut.fill(-1);
    for (int i = 0; i < 26; ++i) {
        lut[static_cast<uint8_t>('A' + i)] = static_cast<int8_t>(i);
        lut[static_cast<uint8_t>('a' + i)] = static_cast<int8_t>(26 + i);
    }
    for (int i = 0; i < 10; ++i) {
        lut[static_cast<uint8_t>('0' + i)] = static_cast<int8_t>(52 + i);
    }
    lut[static_cast<uint8_t>('+')] = 62;
    lut[static_cast<uint8_t>('/')] = 63;
    return lut;
}
inline constexpr std::array<int8_t, 256> kB64Dec = make_b64_dec_lut();

[[nodiscard]] inline std::string base64_encode(const uint8_t* data, size_t len) {
    if (len == 0) return {};
    if (!data) throw std::runtime_error("null base64_encode input");
    if (len > (std::numeric_limits<size_t>::max)() / 4) {
        throw std::runtime_error("base64_encode input too large");
    }
    const size_t out_len = ((len + 2) / 3) * 4;
    std::string out;
    out.resize_and_overwrite(out_len, [data, len](char* dst, size_t) noexcept {
        size_t i = 0;
        size_t o = 0;
        while (i + 3 <= len) {
            const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                               (static_cast<uint32_t>(data[i + 1]) << 8) |
                               static_cast<uint32_t>(data[i + 2]);
            dst[o++] = kB64Enc[(v >> 18) & 0x3Fu];
            dst[o++] = kB64Enc[(v >> 12) & 0x3Fu];
            dst[o++] = kB64Enc[(v >> 6) & 0x3Fu];
            dst[o++] = kB64Enc[v & 0x3Fu];
            i += 3;
        }
        const size_t rem = len - i;
        if (rem == 1) {
            const uint32_t v = static_cast<uint32_t>(data[i]) << 16;
            dst[o++] = kB64Enc[(v >> 18) & 0x3Fu];
            dst[o++] = kB64Enc[(v >> 12) & 0x3Fu];
            dst[o++] = '=';
            dst[o++] = '=';
        } else if (rem == 2) {
            const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                               (static_cast<uint32_t>(data[i + 1]) << 8);
            dst[o++] = kB64Enc[(v >> 18) & 0x3Fu];
            dst[o++] = kB64Enc[(v >> 12) & 0x3Fu];
            dst[o++] = kB64Enc[(v >> 6) & 0x3Fu];
            dst[o++] = '=';
        }
        return o;
    });
    return out;
}

[[nodiscard]] inline std::vector<uint8_t> base64_decode(std::string_view input) {
    const size_t max_out = (input.size() / 4) * 3 + 3;
    std::vector<uint8_t> out;
    out.reserve(max_out);
    uint32_t buf = 0;
    int quad = 0;
    int pad = 0; // 0 = no pad seen, 1 = waiting for second '=', 2 = complete (no more chars allowed)
    for (char ch : input) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            if (pad == 2 || quad < 2) {
                throw std::runtime_error("invalid base64 padding");
            }
            if (quad == 2) {
                pad = 1;
                quad = 3;
            } else { // quad == 3
                if (pad == 1) {
                    if ((buf & 0x0Fu) != 0u) {
                        throw std::runtime_error("invalid base64 non-zero trailing bits");
                    }
                    out.push_back(static_cast<uint8_t>((buf >> 4) & 0xFFu));
                } else {
                    if ((buf & 0x03u) != 0u) {
                        throw std::runtime_error("invalid base64 non-zero trailing bits");
                    }
                    out.push_back(static_cast<uint8_t>((buf >> 10) & 0xFFu));
                    out.push_back(static_cast<uint8_t>((buf >> 2) & 0xFFu));
                }
                pad = 2;
                quad = 0;
                buf = 0;
            }
            continue;
        }
        if (pad != 0) throw std::runtime_error("invalid base64 data after padding");
        const int8_t val = kB64Dec[c];
        if (val < 0) throw std::runtime_error("invalid base64 character");
        buf = (buf << 6) | static_cast<uint32_t>(val);
        ++quad;
        if (quad == 4) {
            out.push_back(static_cast<uint8_t>((buf >> 16) & 0xFFu));
            out.push_back(static_cast<uint8_t>((buf >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(buf & 0xFFu));
            quad = 0;
            buf = 0;
        }
    }
    if (quad != 0) throw std::runtime_error("truncated base64 input");
    return out;
}

[[nodiscard]] inline std::string format_plist_date(std::string_view raw) {
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1);
    if (raw.size() < 19 || raw[4] != '-' || raw[7] != '-' ||
        !(raw[10] == 'T' || raw[10] == 't' || raw[10] == ' ') || raw[13] != ':' || raw[16] != ':') {
        return std::string(raw);
    }
    auto parse_u16 = [&](size_t pos, size_t len, WORD& out_v) -> bool {
        unsigned long val = 0;
        for (size_t i = 0; i < len; ++i) {
            unsigned char c = static_cast<unsigned char>(raw[pos + i]);
            if (c < '0' || c > '9') return false;
            val = val * 10 + (c - '0');
        }
        out_v = static_cast<WORD>(val);
        return true;
    };
    WORD year = 0, month = 0, day = 0, hour = 0, minute = 0, sec = 0;
    if (!parse_u16(0, 4, year) || !parse_u16(5, 2, month) || !parse_u16(8, 2, day) ||
        !parse_u16(11, 2, hour) || !parse_u16(14, 2, minute) || !parse_u16(17, 2, sec)) {
        return std::string(raw);
    }

    size_t pos = 19;
    uint32_t usec = 0;
    if (pos < raw.size() && raw[pos] == '.') {
        ++pos;
        uint32_t mult = 100000;
        while (pos < raw.size() && std::isdigit(static_cast<unsigned char>(raw[pos]))) {
            if (mult > 0) {
                usec += static_cast<uint32_t>(raw[pos] - '0') * mult;
                mult /= 10;
            }
            ++pos;
        }
    }

    auto parse_exact_u = [](std::string_view sv, int64_t& val) -> bool {
        if (sv.empty()) return false;
        for (char ch : sv) {
            if (ch < '0' || ch > '9') return false;
        }
        auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
        return ec == std::errc{} && ptr == sv.data() + sv.size();
    };

    bool has_tz = false;
    int64_t tz_off_sec = 0;
    if (pos < raw.size()) {
        if ((raw[pos] == 'Z' || raw[pos] == 'z') && pos + 1 == raw.size()) {
            has_tz = true;
            tz_off_sec = 0;
        } else if (raw[pos] == '+' || raw[pos] == '-') {
            int64_t sign = (raw[pos] == '-') ? -1 : 1;
            std::string_view rest = raw.substr(pos + 1);
            int64_t hh = 0, mm = 0;
            size_t colon = rest.find(':');
            bool ok = false;
            if (colon != std::string_view::npos) {
                ok = parse_exact_u(rest.substr(0, colon), hh) &&
                     parse_exact_u(rest.substr(colon + 1), mm);
            } else if (rest.size() == 4) {
                ok = parse_exact_u(rest.substr(0, 2), hh) &&
                     parse_exact_u(rest.substr(2, 2), mm);
            } else if (rest.size() == 1 || rest.size() == 2) {
                ok = parse_exact_u(rest, hh);
            }
            if (!ok || hh < 0 || hh > 23 || mm < 0 || mm > 59) {
                return std::string(raw);
            }
            has_tz = true;
            tz_off_sec = sign * (hh * 3600 + mm * 60);
        } else {
            return std::string(raw);
        }
    }

    auto append_u_pad = [](std::string& dst, uint64_t v, size_t width) {
        char tmp[32];
        auto [p, ec] = std::to_chars(tmp, tmp + sizeof(tmp), v);
        size_t n = static_cast<size_t>(p - tmp);
        if (n < width) dst.append(width - n, '0');
        dst.append(tmp, n);
    };

    if (!has_tz) {
        std::string out;
        out.reserve(32);
        append_u_pad(out, year, 4); out.push_back('-');
        append_u_pad(out, month, 2); out.push_back('-');
        append_u_pad(out, day, 2); out.push_back('T');
        append_u_pad(out, hour, 2); out.push_back(':');
        append_u_pad(out, minute, 2); out.push_back(':');
        append_u_pad(out, sec, 2); out.push_back('.');
        append_u_pad(out, usec, 6);
        return out;
    }

    SYSTEMTIME st{};
    st.wYear = year;
    st.wMonth = month;
    st.wDay = day;
    st.wHour = hour;
    st.wMinute = minute;
    st.wSecond = sec;
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return std::string(raw);
    uint64_t ft_u64 = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    int64_t tz_ticks = tz_off_sec * 10000000LL;
    constexpr uint64_t kMaxI64 = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
    if (ft_u64 > kMaxI64 ||
        (tz_ticks > 0 && static_cast<uint64_t>(tz_ticks) > ft_u64) ||
        (tz_ticks < 0 && ft_u64 > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)() + tz_ticks))) {
        return std::string(raw);
    }
    uint64_t utc_u64 = static_cast<uint64_t>(static_cast<int64_t>(ft_u64) - tz_ticks);
    FILETIME utc_ft{};
    utc_ft.dwLowDateTime = static_cast<DWORD>(utc_u64 & 0xFFFFFFFFULL);
    utc_ft.dwHighDateTime = static_cast<DWORD>(utc_u64 >> 32);

    SYSTEMTIME utc_st{}, local_st{};
    FILETIME local_ft{};
    if (!FileTimeToSystemTime(&utc_ft, &utc_st) ||
        !SystemTimeToTzSpecificLocalTime(nullptr, &utc_st, &local_st) ||
        !SystemTimeToFileTime(&local_st, &local_ft)) {
        return std::string(raw);
    }
    uint64_t local_u64 = (static_cast<uint64_t>(local_ft.dwHighDateTime) << 32) | local_ft.dwLowDateTime;
    if (local_u64 > kMaxI64 || utc_u64 > kMaxI64) {
        return std::string(raw);
    }
    int64_t local_off_sec = (static_cast<int64_t>(local_u64) - static_cast<int64_t>(utc_u64)) / 10000000LL;
    char sign = (local_off_sec < 0) ? '-' : '+';
    int64_t abs_min = (local_off_sec < 0 ? -local_off_sec : local_off_sec) / 60;
    uint64_t off_h = static_cast<uint64_t>(abs_min / 60);
    uint64_t off_m = static_cast<uint64_t>(abs_min % 60);

    std::string out;
    out.reserve(40);
    append_u_pad(out, local_st.wYear, 4); out.push_back('-');
    append_u_pad(out, local_st.wMonth, 2); out.push_back('-');
    append_u_pad(out, local_st.wDay, 2); out.push_back('T');
    append_u_pad(out, local_st.wHour, 2); out.push_back(':');
    append_u_pad(out, local_st.wMinute, 2); out.push_back(':');
    append_u_pad(out, local_st.wSecond, 2); out.push_back('.');
    append_u_pad(out, usec, 6);
    if (local_off_sec == 0) {
        out.push_back('Z');
    } else {
        out.push_back(sign);
        append_u_pad(out, off_h, 2); out.push_back(':');
        append_u_pad(out, off_m, 2);
    }
    return out;
}

} // namespace seb::win