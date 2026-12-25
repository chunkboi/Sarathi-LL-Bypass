#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <windows.h>

#include <string_view>

namespace seb::ansi {

struct ColorState {
    bool stdout_color = false;
    bool stderr_color = false;
};

inline ColorState& state() noexcept {
    static ColorState s{};
    return s;
}

inline bool enable_vt_for_handle(DWORD std_id) noexcept {
    HANDLE h = GetStdHandle(std_id);
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    DWORD mode = 0;
    if (!GetConsoleMode(h, &mode)) return false; // Pipe or redirected file
    if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0) {
        if (!SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
            return false;
        }
    }
    return true;
}

inline bool env_has_no_color() noexcept {
    DWORD n = GetEnvironmentVariableW(L"NO_COLOR", nullptr, 0);
    return n > 0;
}

inline void init(bool force_disable = false) noexcept {
    auto& s = state();
    if (force_disable || env_has_no_color()) {
        s.stdout_color = false;
        s.stderr_color = false;
        return;
    }
    s.stdout_color = enable_vt_for_handle(STD_OUTPUT_HANDLE);
    s.stderr_color = enable_vt_for_handle(STD_ERROR_HANDLE);
}

inline void disable_stdout() noexcept { state().stdout_color = false; }

inline constexpr std::string_view kReset   = "\x1b[0m";
inline constexpr std::string_view kBold    = "\x1b[1m";
inline constexpr std::string_view kDim     = "\x1b[2m";
inline constexpr std::string_view kRed     = "\x1b[31m";
inline constexpr std::string_view kGreen   = "\x1b[32m";
inline constexpr std::string_view kYellow  = "\x1b[33m";
inline constexpr std::string_view kBlue    = "\x1b[34m";
inline constexpr std::string_view kMagenta = "\x1b[35m";
inline constexpr std::string_view kCyan    = "\x1b[36m";
inline constexpr std::string_view kBrightRed   = "\x1b[91m";
inline constexpr std::string_view kBrightGreen = "\x1b[92m";
inline constexpr std::string_view kBrightCyan  = "\x1b[96m";
inline constexpr std::string_view kBrightBlack = "\x1b[90m";

inline std::string_view out(std::string_view code) noexcept {
    return state().stdout_color ? code : std::string_view{};
}

inline std::string_view err(std::string_view code) noexcept {
    return state().stderr_color ? code : std::string_view{};
}

} // namespace seb::ansi
