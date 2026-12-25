#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "cdp_js.hpp"
#include "win_crypto.hpp"

#include <charconv>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace seb::cdp {

struct WsaGuard {
    WsaGuard() {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            throw std::runtime_error("WSAStartup failed");
        }
    }
    ~WsaGuard() { WSACleanup(); }
    WsaGuard(const WsaGuard&) = delete;
    WsaGuard& operator=(const WsaGuard&) = delete;
};

struct SocketGuard {
    SOCKET s = INVALID_SOCKET;
    SocketGuard() = default;
    explicit SocketGuard(SOCKET sock) noexcept : s(sock) {}
    ~SocketGuard() { reset(); }
    SocketGuard(const SocketGuard&) = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;
    SocketGuard(SocketGuard&& o) noexcept : s(std::exchange(o.s, INVALID_SOCKET)) {}
    SocketGuard& operator=(SocketGuard&& o) noexcept {
        if (this != &o) {
            reset();
            s = std::exchange(o.s, INVALID_SOCKET);
        }
        return *this;
    }
    void reset() noexcept {
        if (s != INVALID_SOCKET) {
            closesocket(s);
            s = INVALID_SOCKET;
        }
    }
    SOCKET get() const noexcept { return s; }
    SOCKET release() noexcept { return std::exchange(s, INVALID_SOCKET); }
};

[[nodiscard]] inline uint16_t free_local_port() {
    SocketGuard sg(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (sg.get() == INVALID_SOCKET) throw std::runtime_error("socket failed");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(sg.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        throw std::runtime_error("bind failed");
    }
    int len = sizeof(addr);
    if (getsockname(sg.get(), reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        throw std::runtime_error("getsockname failed");
    }
    return ntohs(addr.sin_port);
}

[[nodiscard]] inline SOCKET connect_local(uint16_t port, DWORD timeout_ms = 0) {
    SocketGuard sg(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (sg.get() == INVALID_SOCKET) throw std::runtime_error("socket failed");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (timeout_ms > 0) {
        u_long nb = 1;
        ioctlsocket(sg.get(), static_cast<long>(FIONBIO), &nb);
        int rc = connect(sg.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        if (rc != 0) {
            int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                throw std::runtime_error("connect failed");
            }
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET(sg.get(), &wfds);
            FD_SET(sg.get(), &efds);
            timeval tv{};
            tv.tv_sec = static_cast<long>(timeout_ms / 1000);
            tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
            int sel = select(0, nullptr, &wfds, &efds, &tv);
            if (sel <= 0 || FD_ISSET(sg.get(), &efds) || !FD_ISSET(sg.get(), &wfds)) {
                throw std::runtime_error("connect timeout/refused");
            }
            // select() write-ready doesn't guarantee success on Windows —
            // a RST can briefly appear writable. Verify via SO_ERROR.
            int sock_err = 0;
            int soe_len = sizeof(sock_err);
            if (getsockopt(sg.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&sock_err), &soe_len) != 0 || sock_err != 0) {
                throw std::runtime_error("connect failed (SO_ERROR)");
            }
        }
        u_long blk = 0;
        ioctlsocket(sg.get(), static_cast<long>(FIONBIO), &blk);
        return sg.release();
    }
    if (connect(sg.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        throw std::runtime_error("connect failed");
    }
    return sg.release();
}

[[nodiscard]] inline bool send_all(SOCKET s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = static_cast<int>((std::min<size_t>)(len - sent, 0x40000000ULL));
        int n = send(s, reinterpret_cast<const char*>(data + sent), chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

[[nodiscard]] inline bool recv_exact(SOCKET s, uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        int chunk = static_cast<int>((std::min<size_t>)(len - got, 0x40000000ULL));
        int n = recv(s, reinterpret_cast<char*>(dst + got), chunk, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

[[nodiscard]] inline std::string http_get_local(uint16_t port, const std::string& path) {
    SocketGuard sg(connect_local(port, 50));
    DWORD tv = 1000;
    setsockopt(sg.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    std::string req = "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) +
                      "\r\nConnection: close\r\n\r\n";
    if (!send_all(sg.get(), reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
        throw std::runtime_error("HTTP send failed");
    }
    std::string raw;
    char buf[4096];
    size_t sep = std::string::npos;
    size_t scan_pos = 0;
    size_t content_len = std::string::npos;
    while (true) {
        int n = recv(sg.get(), buf, sizeof(buf), 0);
        if (n < 0) throw std::runtime_error("HTTP recv failed");
        if (n == 0) break;
        raw.append(buf, static_cast<size_t>(n));
        if (raw.size() > 64ULL * 1024 * 1024) {
            throw std::runtime_error("HTTP response too large");
        }
        if (sep == std::string::npos) {
            sep = raw.find("\r\n\r\n", scan_pos);
            if (sep == std::string::npos) {
                scan_pos = (raw.size() >= 3) ? (raw.size() - 3) : 0;
            } else {
                std::string hdr_lower = to_lower_ascii(raw.substr(0, sep));
                size_t line_end = hdr_lower.find("\r\n");
                std::string_view status_line = (line_end == std::string::npos)
                    ? std::string_view(hdr_lower)
                    : std::string_view(hdr_lower).substr(0, line_end);
                if (!status_line.starts_with("http/1.") || status_line.size() < 12) {
                    throw std::runtime_error("invalid HTTP status line");
                }
                size_t sp1 = status_line.find(' ');
                if (sp1 == std::string_view::npos) throw std::runtime_error("invalid HTTP status line");
                while (sp1 < status_line.size() && status_line[sp1] == ' ') ++sp1;
                int status_code = 0;
                auto [sp_ptr, sp_ec] = std::from_chars(
                    status_line.data() + sp1, status_line.data() + status_line.size(), status_code);
                if (sp_ec != std::errc{} || status_code < 200 || status_code >= 300) {
                    throw std::runtime_error("HTTP error status: " + std::to_string(status_code));
                }

                // Parse headers line by line
                size_t hpos = (line_end == std::string::npos) ? hdr_lower.size() : line_end + 2;
                while (hpos < hdr_lower.size()) {
                    size_t next_eol = hdr_lower.find("\r\n", hpos);
                    std::string_view line = (next_eol == std::string::npos)
                        ? std::string_view(hdr_lower).substr(hpos)
                        : std::string_view(hdr_lower).substr(hpos, next_eol - hpos);
                    if (line.starts_with("transfer-encoding:") &&
                        line.find("chunked") != std::string_view::npos) {
                        throw std::runtime_error("unsupported chunked transfer-encoding");
                    }
                    if (line.starts_with("content-length:")) {
                        std::string_view val = line.substr(15);
                        while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.remove_prefix(1);
                        while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.remove_suffix(1);
                        uint64_t parsed_cl = 0;
                        auto [cl_ptr, cl_ec] = std::from_chars(val.data(), val.data() + val.size(), parsed_cl);
                        if (cl_ec != std::errc{} || cl_ptr != val.data() + val.size() ||
                            parsed_cl > 64ULL * 1024 * 1024) {
                            throw std::runtime_error("invalid HTTP Content-Length");
                        }
                        content_len = static_cast<size_t>(parsed_cl);
                    }
                    if (next_eol == std::string::npos) break;
                    hpos = next_eol + 2;
                }
            }
        }
        if (sep != std::string::npos && content_len != std::string::npos &&
            raw.size() - (sep + 4) >= content_len) {
            break;
        }
    }
    if (sep == std::string::npos) throw std::runtime_error("invalid HTTP response");
    if (content_len != std::string::npos) {
        if (raw.size() - (sep + 4) < content_len) {
            throw std::runtime_error("truncated HTTP response body");
        }
        return raw.substr(sep + 4, content_len);
    }
    return raw.substr(sep + 4);
}

struct WsClient {
    SOCKET s = INVALID_SOCKET;
    std::vector<uint8_t> rx_buf;
    std::vector<uint8_t> tx_buf;
    size_t rx_off = 0;

    WsClient() = default;
    ~WsClient() { reset(); }
    WsClient(const WsClient&) = delete;
    WsClient& operator=(const WsClient&) = delete;
    WsClient(WsClient&& o) noexcept
        : s(std::exchange(o.s, INVALID_SOCKET)),
          rx_buf(std::move(o.rx_buf)),
          tx_buf(std::move(o.tx_buf)),
          rx_off(std::exchange(o.rx_off, 0)) {}
    WsClient& operator=(WsClient&& o) noexcept {
        if (this != &o) {
            reset();
            s = std::exchange(o.s, INVALID_SOCKET);
            rx_buf = std::move(o.rx_buf);
            tx_buf = std::move(o.tx_buf);
            rx_off = std::exchange(o.rx_off, 0);
        }
        return *this;
    }

    void reset() noexcept {
        if (s != INVALID_SOCKET) {
            closesocket(s);
            s = INVALID_SOCKET;
        }
        rx_buf.clear();
        rx_off = 0;
    }

    [[nodiscard]] bool read_exact_buffered(uint8_t* dst, size_t len) {
        size_t got = 0;
        if (rx_off < rx_buf.size()) {
            size_t avail = rx_buf.size() - rx_off;
            size_t take = (std::min)(avail, len);
            std::memcpy(dst, rx_buf.data() + rx_off, take);
            rx_off += take;
            got += take;
            if (rx_off == rx_buf.size()) {
                rx_buf.clear();
                rx_off = 0;
            }
        }
        if (got < len) {
            return recv_exact(s, dst + got, len - got);
        }
        return true;
    }

    [[nodiscard]] static WsClient connect_ws(const std::string& ws_url) {
        const std::string_view prefix = "ws://";
        if (!std::string_view(ws_url).starts_with(prefix)) {
            throw std::runtime_error("only ws:// supported for local CDP");
        }
        std::string_view rest = std::string_view(ws_url).substr(prefix.size());
        size_t slash = rest.find('/');
        std::string_view host_port = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
        std::string path = (slash == std::string_view::npos) ? "/" : std::string(rest.substr(slash));
        size_t colon = host_port.find(':');
        if (colon == std::string_view::npos) throw std::runtime_error("missing port in ws url");
        std::string_view host = host_port.substr(0, colon);
        if (host != "127.0.0.1" && host != "localhost") {
            throw std::runtime_error("refusing non-loopback ws host");
        }
        std::string_view port_sv = host_port.substr(colon + 1);
        uint32_t port_u = 0;
        auto [p_ptr, p_ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_u);
        if (p_ec != std::errc{} || p_ptr != port_sv.data() + port_sv.size() || port_u == 0 || port_u > 65535) {
            throw std::runtime_error("invalid port in ws url");
        }
        uint16_t port = static_cast<uint16_t>(port_u);

        SocketGuard sg(connect_local(port, 5000));
        BOOL nodelay = TRUE;
        setsockopt(sg.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
        int rcv_buf_sz = 262144;
        setsockopt(sg.get(), SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&rcv_buf_sz), sizeof(rcv_buf_sz));
        DWORD hs_tv = 10000;
        setsockopt(sg.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&hs_tv), sizeof(hs_tv));
        DWORD snd_tv = 15000;
        setsockopt(sg.get(), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&snd_tv), sizeof(snd_tv));

        uint8_t key_raw[16]{};
        if (BCryptGenRandom(nullptr, key_raw, sizeof(key_raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            throw std::runtime_error("BCryptGenRandom failed for Sec-WebSocket-Key");
        }
        std::string key = win::base64_encode(key_raw, sizeof(key_raw));
        std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + std::string(host_port) +
                          "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                          "\r\nSec-WebSocket-Version: 13\r\n\r\n";
        if (!send_all(sg.get(), reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
            throw std::runtime_error("ws handshake send failed");
        }

        std::string hdr;
        char chunk[2048];
        size_t hdr_end = std::string::npos;
        size_t scan_pos = 0;
        while (hdr_end == std::string::npos) {
            int n = recv(sg.get(), chunk, sizeof(chunk), 0);
            if (n <= 0) {
                throw std::runtime_error("ws handshake EOF");
            }
            hdr.append(chunk, static_cast<size_t>(n));
            hdr_end = hdr.find("\r\n\r\n", scan_pos);
            if (hdr_end == std::string::npos) {
                if (hdr.size() > 16384) {
                    throw std::runtime_error("ws handshake header too large");
                }
                scan_pos = (hdr.size() >= 3) ? (hdr.size() - 3) : 0;
            }
        }
        if (hdr_end > 16384) {
            throw std::runtime_error("ws handshake header too large");
        }

        // Validate HTTP/1.1 101 status line, Upgrade/Connection headers, and Sec-WebSocket-Accept
        std::string_view hdr_sv(hdr.data(), hdr_end);
        size_t crlf0 = hdr_sv.find("\r\n");
        std::string_view status_line = (crlf0 != std::string_view::npos) ? hdr_sv.substr(0, crlf0) : hdr_sv;
        if (!status_line.starts_with("HTTP/1.1 101") ||
            (status_line.size() > 12 && status_line[12] != ' ')) {
            std::string snippet(status_line.substr(0, (std::min)(status_line.size(), size_t(64))));
            throw std::runtime_error("ws upgrade failed: " + snippet);
        }

        std::string hdr_lower = to_lower_ascii(std::string(hdr_sv));
        bool has_upgrade = false;
        bool has_connection = false;
        std::string accept_val;
        size_t hpos = (crlf0 == std::string_view::npos) ? hdr_lower.size() : crlf0 + 2;
        while (hpos < hdr_lower.size()) {
            size_t next_eol = hdr_lower.find("\r\n", hpos);
            std::string_view line_l = (next_eol == std::string_view::npos)
                ? std::string_view(hdr_lower).substr(hpos)
                : std::string_view(hdr_lower).substr(hpos, next_eol - hpos);
            std::string_view line_orig = (next_eol == std::string_view::npos)
                ? hdr_sv.substr(hpos)
                : hdr_sv.substr(hpos, next_eol - hpos);
            auto trim_sv = [](std::string_view v) {
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
                return v;
            };
            if (line_l.starts_with("upgrade:") && trim_sv(line_l.substr(8)) == "websocket") {
                has_upgrade = true;
            } else if (line_l.starts_with("connection:")) {
                std::string_view conn_val = line_l.substr(11);
                size_t tok_start = 0;
                while (tok_start <= conn_val.size()) {
                    size_t comma = conn_val.find(',', tok_start);
                    std::string_view tok = (comma == std::string_view::npos)
                        ? conn_val.substr(tok_start)
                        : conn_val.substr(tok_start, comma - tok_start);
                    if (trim_sv(tok) == "upgrade") {
                        has_connection = true;
                        break;
                    }
                    if (comma == std::string_view::npos) break;
                    tok_start = comma + 1;
                }
            } else if (line_l.starts_with("sec-websocket-accept:")) {
                if (!accept_val.empty()) {
                    throw std::runtime_error("duplicate Sec-WebSocket-Accept header");
                }
                accept_val = std::string(trim_sv(line_orig.substr(21)));
            }
            if (next_eol == std::string_view::npos) break;
            hpos = next_eol + 2;
        }
        std::string accept_input = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        auto accept_sha1 = win::sha1_raw(
            reinterpret_cast<const uint8_t*>(accept_input.data()), accept_input.size());
        std::string expected_accept = win::base64_encode(accept_sha1.data(), accept_sha1.size());
        if (!has_upgrade || !has_connection || accept_val != expected_accept) {
            throw std::runtime_error("ws handshake validation failed");
        }

        DWORD no_tv = 0;
        setsockopt(sg.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&no_tv), sizeof(no_tv));

        WsClient client;
        client.s = sg.release();
        const size_t body_off = hdr_end + 4;
        if (body_off < hdr.size()) {
            client.rx_buf.assign(
                reinterpret_cast<const uint8_t*>(hdr.data() + body_off),
                reinterpret_cast<const uint8_t*>(hdr.data() + hdr.size()));
        }
        return client;
    }

    static void mask_bytes_inplace(uint8_t* dst, size_t len, const uint8_t mask[4]) noexcept {
        const uint8_t mask8[8] = {mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3]};
        uint64_t mask64 = 0;
        std::memcpy(&mask64, mask8, sizeof(mask64));
        size_t i = 0;
        for (; i + 8 <= len; i += 8) {
            uint64_t chunk = 0;
            std::memcpy(&chunk, dst + i, sizeof(chunk));
            chunk ^= mask64;
            std::memcpy(dst + i, &chunk, sizeof(chunk));
        }
        for (; i < len; ++i) {
            dst[i] = static_cast<uint8_t>(dst[i] ^ mask[i & 3]);
        }
    }

    static bool wsasend_two(SOCKET sock, const uint8_t* hdr, size_t hdr_len, uint8_t* body, size_t body_len) noexcept {
        WSABUF bufs[2];
        bufs[0].buf = const_cast<CHAR*>(reinterpret_cast<const char*>(hdr));
        bufs[0].len = static_cast<ULONG>(hdr_len);
        bufs[1].buf = reinterpret_cast<CHAR*>(body);
        bufs[1].len = static_cast<ULONG>(body_len);
        size_t idx = 0;
        while (idx < 2) {
            DWORD sent = 0;
            if (idx == 0 && bufs[0].len == 0) { ++idx; continue; }
            if (idx == 1 && bufs[1].len == 0) break;
            DWORD nbufs = static_cast<DWORD>(2 - idx);
            if (WSASend(sock, bufs + idx, nbufs, &sent, 0, nullptr, nullptr) == SOCKET_ERROR || sent == 0) {
                return false;
            }
            while (idx < 2 && sent > 0) {
                if (sent >= bufs[idx].len) {
                    sent -= bufs[idx].len;
                    bufs[idx].len = 0;
                    ++idx;
                } else {
                    bufs[idx].buf += sent;
                    bufs[idx].len -= sent;
                    sent = 0;
                }
            }
        }
        return true;
    }

    [[nodiscard]] bool send_frame_inplace(uint8_t opcode, uint8_t* data, size_t len) {
        // RFC 6455 §5.3: masking key MUST be chosen unpredictably per frame.
        uint8_t mask[4]{};
        if (BCryptGenRandom(nullptr, mask, sizeof(mask), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return false;
        }
        uint8_t hdr[14];
        size_t hdr_len = 0;
        hdr[hdr_len++] = static_cast<uint8_t>(0x80 | opcode);
        if (len < 126) {
            hdr[hdr_len++] = static_cast<uint8_t>(0x80 | len);
        } else if (len <= 65535) {
            hdr[hdr_len++] = 0x80 | 126;
            hdr[hdr_len++] = static_cast<uint8_t>((len >> 8) & 0xFF);
            hdr[hdr_len++] = static_cast<uint8_t>(len & 0xFF);
        } else {
            hdr[hdr_len++] = 0x80 | 127;
            uint64_t ulen = len;
            for (int shift = 56; shift >= 0; shift -= 8) {
                hdr[hdr_len++] = static_cast<uint8_t>((ulen >> shift) & 0xFF);
            }
        }
        std::memcpy(hdr + hdr_len, mask, 4);
        hdr_len += 4;
        if (len > 0) mask_bytes_inplace(data, len, mask);
        return wsasend_two(s, hdr, hdr_len, data, len);
    }

    [[nodiscard]] bool send_frame(uint8_t opcode, const uint8_t* data, size_t len) {
        tx_buf.assign(data, data + len);
        return send_frame_inplace(opcode, tx_buf.data(), tx_buf.size());
    }

    [[nodiscard]] bool send_text_inplace(std::string& text) {
        return send_frame_inplace(0x1, reinterpret_cast<uint8_t*>(text.data()), text.size());
    }

    [[nodiscard]] bool send_text(const std::string& text) {
        return send_frame(0x1, reinterpret_cast<const uint8_t*>(text.data()), text.size());
    }

    [[nodiscard]] bool read_message(std::string& out, bool& closed) {
        out.clear();
        closed = false;
        uint8_t first_op = 0;
        constexpr uint64_t MAX_MESSAGE = 256ULL * 1024 * 1024; // 256 MiB
        while (true) {
            uint8_t hdr[2];
            if (!read_exact_buffered(hdr, 2)) return false;
            // RFC 6455 §5.2: RSV1-3 must be 0 when no extensions are negotiated.
            if ((hdr[0] & 0x70) != 0) return false;
            bool fin = (hdr[0] & 0x80) != 0;
            uint8_t opcode = hdr[0] & 0x0F;
            bool masked = (hdr[1] & 0x80) != 0;
            // RFC 6455 §5.1: server-to-client frames MUST NOT be masked.
            if (masked) return false;
            uint64_t len = hdr[1] & 0x7F;
            if (len == 126) {
                uint8_t b[2];
                if (!read_exact_buffered(b, 2)) return false;
                len = (static_cast<uint64_t>(b[0]) << 8) | b[1];
            } else if (len == 127) {
                uint8_t b[8];
                if (!read_exact_buffered(b, 8)) return false;
                len = 0;
                for (int i = 0; i < 8; ++i) len = (len << 8) | b[i];
            }
            // RFC 6455 §5.5: control frames must not be fragmented and payload <= 125 bytes.
            if ((opcode & 0x08) != 0 && (!fin || len > 125)) return false;
            // Enforce cumulative message limit across all continuation frames.
            if (len > MAX_MESSAGE || len > MAX_MESSAGE - out.size()) return false;
            uint8_t mask[4]{};
            if (masked && !read_exact_buffered(mask, 4)) return false;
            // Receive directly into the output buffer instead of allocating a
            // temporary vector for every frame.
            const size_t base = out.size();
            out.resize(base + static_cast<size_t>(len));
            if (len > 0 &&
                !read_exact_buffered(reinterpret_cast<uint8_t*>(out.data() + base), static_cast<size_t>(len))) {
                out.resize(base);
                return false;
            }
            if (masked && len > 0) {
                uint8_t* payload = reinterpret_cast<uint8_t*>(out.data() + base);
                const size_t n = static_cast<size_t>(len);
                const uint8_t mask8[8] = {mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3]};
                uint64_t mask64 = 0;
                std::memcpy(&mask64, mask8, 8);
                size_t i = 0;
                for (; i + 8 <= n; i += 8) {
                    uint64_t w = 0;
                    std::memcpy(&w, payload + i, 8);
                    w ^= mask64;
                    std::memcpy(payload + i, &w, 8);
                }
                for (; i < n; ++i) payload[i] ^= mask[i & 3];
            }
            if (opcode == 0x8) {
                // RFC 6455 §5.5.1: echo close frame before closing connection.
                const size_t close_len = (len >= 2) ? 2 : 0;
                (void)send_frame(0x8, reinterpret_cast<const uint8_t*>(out.data() + base), close_len);
                out.resize(base);
                closed = true;
                return false;
            }
            if (opcode == 0x9) {
                if (!send_frame(0xA, reinterpret_cast<const uint8_t*>(out.data() + base), static_cast<size_t>(len))) {
                    out.resize(base);
                    return false;
                }
                out.resize(base);
                continue;
            }
            if (opcode == 0xA) {
                out.resize(base);
                continue;
            }
            if (opcode == 0) {
                if (first_op == 0) return false;
            } else {
                if (first_op != 0) return false;
                first_op = opcode;
            }
            if (fin) break;
        }
        if (first_op != 0x1) out.clear();
        return true;
    }
};


} // namespace seb::cdp
