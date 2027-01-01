#include "util.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <zlib.h>

namespace millennium {
namespace {

constexpr char kBase64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr char kBase32Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

Bytes digest(const EVP_MD* md, const uint8_t* data, size_t size) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    Bytes out;
    unsigned int len = 0;
    if (EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
        EVP_DigestUpdate(ctx, data, size) == 1) {
        out.resize(static_cast<size_t>(EVP_MD_get_size(md)));
        if (EVP_DigestFinal_ex(ctx, out.data(), &len) == 1) {
            out.resize(len);
        } else {
            out.clear();
        }
    }
    EVP_MD_CTX_free(ctx);
    return out;
}

} // namespace

std::string base64Encode(const Bytes& data) {
    return base64Encode(std::string_view(reinterpret_cast<const char*>(data.data()), data.size()));
}

std::string base64Encode(std::string_view data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < data.size()) {
        uint32_t v = (static_cast<uint8_t>(data[i]) << 16) |
                     (static_cast<uint8_t>(data[i + 1]) << 8) |
                     static_cast<uint8_t>(data[i + 2]);
        out.push_back(kBase64Alphabet[(v >> 18) & 0x3F]);
        out.push_back(kBase64Alphabet[(v >> 12) & 0x3F]);
        out.push_back(kBase64Alphabet[(v >> 6) & 0x3F]);
        out.push_back(kBase64Alphabet[v & 0x3F]);
        i += 3;
    }
    if (i < data.size()) {
        uint32_t v = static_cast<uint8_t>(data[i]) << 16;
        if (i + 1 < data.size()) v |= static_cast<uint8_t>(data[i + 1]) << 8;
        out.push_back(kBase64Alphabet[(v >> 18) & 0x3F]);
        out.push_back(kBase64Alphabet[(v >> 12) & 0x3F]);
        out.push_back(i + 1 < data.size() ? kBase64Alphabet[(v >> 6) & 0x3F] : '=');
        out.push_back('=');
    }
    return out;
}

std::optional<Bytes> base64Decode(std::string_view text) {
    static const std::array<int8_t, 256> table = [] {
        std::array<int8_t, 256> t{};
        t.fill(-1);
        for (int i = 0; i < 64; ++i) t[static_cast<uint8_t>(kBase64Alphabet[i])] = static_cast<int8_t>(i);
        return t;
    }();

    Bytes out;
    out.reserve(text.size() * 3 / 4);
    uint32_t buffer = 0;
    int bits = 0;
    for (unsigned char c : text) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=') break;
        int8_t v = table[c];
        if (v < 0) return std::nullopt;
        buffer = (buffer << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    // Reject impossible trailing single character or non-zero padding bits.
    if (bits >= 6) return std::nullopt;
    if (bits > 0 && (buffer & ((1u << bits) - 1u)) != 0) return std::nullopt;
    return out;
}

std::string base32Encode(const Bytes& data) {
    std::string out;
    out.reserve((data.size() * 8 + 4) / 5);
    uint64_t buffer = 0;
    int bits = 0;
    for (uint8_t byte : data) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kBase32Alphabet[(buffer >> bits) & 0x1F]);
        }
    }
    if (bits > 0) {
        out.push_back(kBase32Alphabet[(buffer << (5 - bits)) & 0x1F]);
    }
    return out;
}

std::string hexEncode(const Bytes& data) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(digits[(b >> 4) & 0xF]);
        out.push_back(digits[b & 0xF]);
    }
    return out;
}

std::optional<Bytes> hexDecode(std::string_view text) {
    if (text.size() % 2 != 0) return std::nullopt;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Bytes out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        int hi = nibble(text[i]);
        int lo = nibble(text[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

Bytes randomBytes(size_t count) {
    Bytes out(count);
    if (count > 0 && RAND_bytes(out.data(), static_cast<int>(count)) != 1) {
        for (size_t i = 0; i < count; ++i) out[i] = static_cast<uint8_t>(std::rand() & 0xFF);
    }
    return out;
}

std::string randomGuid() {
    Bytes b = randomBytes(16);
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    std::string h = hexEncode(b);
    return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" +
           h.substr(16, 4) + "-" + h.substr(20, 12);
}

Bytes sha256(const Bytes& data) { return digest(EVP_sha256(), data.data(), data.size()); }
Bytes sha256(std::string_view text) {
    return digest(EVP_sha256(), reinterpret_cast<const uint8_t*>(text.data()), text.size());
}
Bytes md5(const Bytes& data) { return digest(EVP_md5(), data.data(), data.size()); }

std::string utf16le(std::string_view text) {
    std::string out;
    out.reserve(text.size() * 2);
    for (unsigned char c : text) {
        out.push_back(static_cast<char>(c));
        out.push_back('\0');
    }
    return out;
}

Bytes gzipCompress(const Bytes& data) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_BEST_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return {};
    }
    zs.next_in = const_cast<Bytef*>(data.data());
    zs.avail_in = static_cast<uInt>(data.size());
    Bytes out;
    std::array<uint8_t, 16384> chunk{};
    int rc = Z_OK;
    do {
        zs.next_out = chunk.data();
        zs.avail_out = static_cast<uInt>(chunk.size());
        rc = deflate(&zs, Z_FINISH);
        size_t produced = chunk.size() - zs.avail_out;
        out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(produced));
    } while (rc == Z_OK);
    deflateEnd(&zs);
    if (rc != Z_STREAM_END) return {};
    return out;
}

std::optional<Bytes> gzipDecompress(const Bytes& data) {
    if (data.empty()) return std::nullopt;
    z_stream zs{};
    if (inflateInit2(&zs, 15 + 16) != Z_OK) return std::nullopt;
    zs.next_in = const_cast<Bytef*>(data.data());
    zs.avail_in = static_cast<uInt>(data.size());
    Bytes out;
    std::array<uint8_t, 16384> chunk{};
    constexpr size_t kMaxOutput = 64 * 1024 * 1024;
    int rc = Z_OK;
    do {
        zs.next_out = chunk.data();
        zs.avail_out = static_cast<uInt>(chunk.size());
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            return std::nullopt;
        }
        size_t produced = chunk.size() - zs.avail_out;
        out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(produced));
        if (out.size() > kMaxOutput) {
            inflateEnd(&zs);
            return std::nullopt;
        }
    } while (rc != Z_STREAM_END && (zs.avail_in > 0 || zs.avail_out == 0));
    inflateEnd(&zs);
    if (rc != Z_STREAM_END) return std::nullopt;
    return out;
}

Bytes xorBytes(const Bytes& data, uint8_t key) {
    Bytes out = data;
    for (auto& b : out) b ^= key;
    return out;
}

int64_t unixNow() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

namespace {

// .NET DateTimeOffset.Now.Ticks is the local wall clock expressed in ticks, not UTC.
// The official converter formats DateTime values without a zone suffix, so every
// wire timestamp is a local wall-clock value.
int64_t localUtcOffset(int64_t unixSeconds) {
    std::time_t t = static_cast<std::time_t>(unixSeconds);
    std::tm lt{};
#if defined(_WIN32)
    localtime_s(&lt, &t);
    std::time_t wallAsUtc = _mkgmtime(&lt);
#else
    localtime_r(&t, &lt);
    std::time_t wallAsUtc = timegm(&lt);
#endif
    if (wallAsUtc == static_cast<std::time_t>(-1)) return 0;
    return static_cast<int64_t>(wallAsUtc) - unixSeconds;
}

} // namespace

int64_t nowFtTicks() {
    auto now = std::chrono::system_clock::now();
    auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    int64_t seconds = ns / 1000000000LL;
    int64_t subTicks = (ns % 1000000000LL) / 100;
    if (subTicks < 0) subTicks = 0;
    int64_t localSeconds = seconds + localUtcOffset(seconds);
    return (localSeconds + 62135596800LL) * 10000000LL + subTicks;
}

int64_t unixToNetTicks(int64_t unixSeconds) {
    if (unixSeconds <= 0) return 0;
    int64_t localSeconds = unixSeconds + localUtcOffset(unixSeconds);
    return (localSeconds + 62135596800LL) * 10000000LL;
}

std::string formatDate(int64_t unixSeconds) {
    if (unixSeconds <= 0) return "";
    if (unixSeconds >= 253402300799LL) return "9999-12-31T23:59:59.9999999";
    std::time_t t = static_cast<std::time_t>(unixSeconds);
    std::tm tmv{};
#if defined(_WIN32)
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d", tmv.tm_year + 1900,
                  tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return std::string(buf);
}

int64_t parseDateValue(const json& value, int64_t fallback) {
    if (value.is_null()) return fallback;
    if (value.is_number_integer()) {
        int64_t v = value.get<int64_t>();
        if (v > 100000000000000000LL) {
            // .NET ticks (local wall clock) -> unix seconds
            int64_t localSeconds = v / 10000000LL - 62135596800LL;
            return localSeconds - localUtcOffset(localSeconds);
        }
        return v;
    }
    if (!value.is_string()) return fallback;
    std::string s = trimCopy(value.get<std::string>());
    if (s.empty()) return fallback;
    int y = 0, m = 0, d = 0, hh = 0, mm = 0, ss = 0;
    if (std::sscanf(s.c_str(), "%d-%d-%d", &y, &m, &d) != 3) return fallback;
    size_t tpos = s.find('T');
    if (tpos == std::string::npos) tpos = s.find(' ');
    if (tpos != std::string::npos) {
        std::sscanf(s.c_str() + tpos + 1, "%d:%d:%d", &hh, &mm, &ss);
    }
    if (y >= 9999) return 253402300799LL;
    std::tm tmv{};
    tmv.tm_year = y - 1900;
    tmv.tm_mon = m - 1;
    tmv.tm_mday = d;
    tmv.tm_hour = hh;
    tmv.tm_min = mm;
    tmv.tm_sec = ss;
    tmv.tm_isdst = -1;
    std::time_t t = std::mktime(&tmv);
    if (t == static_cast<std::time_t>(-1)) return fallback;
    return static_cast<int64_t>(t);
}

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string trimCopy(std::string_view s) {
    size_t start = 0;
    size_t end = s.size();
    while (start < end && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return std::string(s.substr(start, end - start));
}

bool parseInt64(const json& value, int64_t& out) {
    if (value.is_number_integer()) {
        out = value.get<int64_t>();
        return true;
    }
    if (value.is_number_unsigned()) {
        out = static_cast<int64_t>(value.get<uint64_t>());
        return true;
    }
    if (value.is_number_float()) {
        double d = value.get<double>();
        out = static_cast<int64_t>(d);
        return true;
    }
    if (value.is_string()) {
        std::string s = trimCopy(value.get<std::string>());
        if (s.empty()) return false;
        try {
            size_t pos = 0;
            long long v = std::stoll(s, &pos);
            if (pos != s.size()) return false;
            out = static_cast<int64_t>(v);
            return true;
        } catch (...) {
            return false;
        }
    }
    return false;
}

} // namespace millennium
