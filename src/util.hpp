#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace millennium {

using ojson = nlohmann::ordered_json;
using json = nlohmann::json;
using Bytes = std::vector<uint8_t>;

// Encoding helpers
std::string base64Encode(const Bytes& data);
std::string base64Encode(std::string_view data);
std::optional<Bytes> base64Decode(std::string_view text);
std::string base32Encode(const Bytes& data);
std::string hexEncode(const Bytes& data);
std::optional<Bytes> hexDecode(std::string_view text);

// Randomness / digests
Bytes randomBytes(size_t count);
std::string randomGuid();
Bytes sha256(const Bytes& data);
Bytes sha256(std::string_view text);
Bytes md5(const Bytes& data);
std::string utf16le(std::string_view text);

// Compression
Bytes gzipCompress(const Bytes& data);
std::optional<Bytes> gzipDecompress(const Bytes& data);
Bytes xorBytes(const Bytes& data, uint8_t key);

// Time
int64_t unixNow();
int64_t nowFtTicks();
int64_t unixToNetTicks(int64_t unixSeconds);
std::string formatDate(int64_t unixSeconds);
int64_t parseDateValue(const json& value, int64_t fallback = 0);

// Strings / JSON
std::string toLower(std::string s);
bool iequals(std::string_view a, std::string_view b);
std::string trimCopy(std::string_view s);
bool parseInt64(const json& value, int64_t& out);

} // namespace millennium
