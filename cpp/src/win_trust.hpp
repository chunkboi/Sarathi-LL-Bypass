#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "win_crypto.hpp"

namespace seb::win {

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


} // namespace seb::win
