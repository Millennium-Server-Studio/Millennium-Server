#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <cpp-httplib/httplib.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "client_patch.hpp"
#include "gamescale_patch.hpp"
#include "config.hpp"
#include "crypto.hpp"
#include "gateway.hpp"
#include "http_server.hpp"
#include "protocol.hpp"
#include "storage.hpp"
#include "util.hpp"

using namespace millennium;

namespace {

int gChecks = 0;
int gFailures = 0;
std::string gCurrentTest;
std::vector<std::string> gFailedList;

void reportFail(const std::string& msg, const char* file, int line) {
    ++gFailures;
    std::string entry = "[" + gCurrentTest + "] " + file + ":" + std::to_string(line) + ": " + msg;
    gFailedList.push_back(entry);
    std::printf("    FAIL %s\n", entry.c_str());
}

template <typename T>
std::string toDisplay(const T& v) {
    std::ostringstream oss;
    oss << v;
    return oss.str();
}
inline std::string toDisplay(const std::string& v) { return "\"" + v + "\""; }
inline std::string toDisplay(const char* v) { return std::string("\"") + v + "\""; }
inline std::string toDisplay(bool v) { return v ? "true" : "false"; }
inline std::string toDisplay(const json& v) { return v.dump(); }

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++gChecks;                                                               \
        if (!(cond)) reportFail("CHECK failed: " #cond, __FILE__, __LINE__);     \
    } while (0)

#define CHECK_MSG(cond, msg)                                                     \
    do {                                                                         \
        ++gChecks;                                                               \
        if (!(cond))                                                             \
            reportFail(std::string("CHECK failed: " #cond " — ") + std::string(msg), __FILE__, __LINE__); \
    } while (0)

#define CHECK_EQ(a, b)                                                                                 \
    do {                                                                                               \
        ++gChecks;                                                                                     \
        auto&& _a = (a);                                                                               \
        auto&& _b = (b);                                                                               \
        if (!(_a == _b)) {                                                                             \
            reportFail(std::string("CHECK_EQ failed: " #a " == " #b " (got ") + toDisplay(_a) +      \
                       " vs " + toDisplay(_b) + ")", __FILE__, __LINE__);                             \
        }                                                                                              \
    } while (0)

// ---------------------------------------------------------------------------
// Generic JSON expectations
// ---------------------------------------------------------------------------

void expectIntImpl(const json& obj, const char* field, int64_t expected, const char* file, int line) {
    ++gChecks;
    if (!obj.is_object() || !obj.contains(field)) {
        reportFail(std::string("missing field '") + field + "' in " + obj.dump().substr(0, 200), file, line);
        return;
    }
    int64_t v = 0;
    if (!parseInt64(obj[field], v) || v != expected) {
        reportFail(std::string("field '") + field + "' expected " + std::to_string(expected) + " got " + obj[field].dump(), file, line);
    }
}

void expectStrImpl(const json& obj, const char* field, const std::string& expected, const char* file, int line) {
    ++gChecks;
    if (!obj.is_object() || !obj.contains(field) || !obj[field].is_string()) {
        reportFail(std::string("missing string field '") + field + "' in " + obj.dump().substr(0, 200), file, line);
        return;
    }
    if (obj[field].get<std::string>() != expected) {
        reportFail(std::string("field '") + field + "' expected " + toDisplay(expected) + " got " + obj[field].dump(), file, line);
    }
}

void expectBoolImpl(const json& obj, const char* field, bool expected, const char* file, int line) {
    ++gChecks;
    if (!obj.is_object() || !obj.contains(field) || !obj[field].is_boolean()) {
        reportFail(std::string("missing bool field '") + field + "' in " + obj.dump().substr(0, 200), file, line);
        return;
    }
    if (obj[field].get<bool>() != expected) {
        reportFail(std::string("field '") + field + "' expected " + (expected ? "true" : "false") + " got " + obj[field].dump(), file, line);
    }
}

void expectEmptyArrayImpl(const json& obj, const char* field, const char* file, int line) {
    ++gChecks;
    if (!obj.is_object() || !obj.contains(field) || !obj[field].is_array() || !obj[field].empty()) {
        reportFail(std::string("expected empty array field '") + field + "' in " + obj.dump().substr(0, 220), file, line);
    }
}

void expectEmptyObjectImpl(const json& obj, const char* field, const char* file, int line) {
    ++gChecks;
    if (!obj.is_object() || !obj.contains(field) || !obj[field].is_object() || !obj[field].empty()) {
        reportFail(std::string("expected empty object field '") + field + "' in " + obj.dump().substr(0, 220), file, line);
    }
}

#define EXPECT_INT(obj, fld, val) expectIntImpl((obj), (fld), (val), __FILE__, __LINE__)
#define EXPECT_STR(obj, fld, val) expectStrImpl((obj), (fld), (val), __FILE__, __LINE__)
#define EXPECT_BOOL(obj, fld, val) expectBoolImpl((obj), (fld), (val), __FILE__, __LINE__)
#define EXPECT_EMPTY_ARR(obj, fld) expectEmptyArrayImpl((obj), (fld), __FILE__, __LINE__)
#define EXPECT_EMPTY_OBJ(obj, fld) expectEmptyObjectImpl((obj), (fld), __FILE__, __LINE__)

const json* requireChildImpl(const json& parent, const char* key, const char* file, int line) {
    ++gChecks;
    if (!parent.is_object() || !parent.contains(key)) {
        reportFail(std::string("missing child response '") + key + "'", file, line);
        return nullptr;
    }
    if (!parent[key].is_object()) {
        reportFail(std::string("child response is not an object: '") + key + "'", file, line);
        return nullptr;
    }
    return &parent[key];
}

#define REQUIRE_CHILD(parent, key) requireChildImpl((parent), (key), __FILE__, __LINE__)

// ---------------------------------------------------------------------------
// Gateway test client
// ---------------------------------------------------------------------------

constexpr uint8_t kTestXorKey = 0xD9;

struct Session {
    int64_t accountId = 0;
    std::string token;
};

struct Reply {
    int httpStatus = 0;
    bool parsed = false;
    std::string parseError;
    std::string outerProtocol;
    json inner;
    std::string rawBody;
};

Bytes wrapPayloadBody(const Bytes& body) {
    Bytes gz = gzipCompress(body);
    Bytes out;
    uint32_t n = static_cast<uint32_t>(body.size());
    out.push_back(static_cast<uint8_t>(n & 0xFF));
    out.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((n >> 24) & 0xFF));
    out.insert(out.end(), gz.begin(), gz.end());
    return xorBytes(out, kTestXorKey);
}

// PacketCryptManager.EncryptRequest layout:
// [crc 4B][typeConversion 4B][keyLen 1B][ivLen 1B][headerKey][headerIv][gzip+XOR body]
Bytes buildMxFromBody(const Bytes& body, const Bytes& headerKey = {}, const Bytes& headerIv = {}) {
    Bytes wrapped = wrapPayloadBody(body);
    Bytes mx;
    mx.insert(mx.end(), {uint8_t(0), uint8_t(0), uint8_t(0), uint8_t(0)});
    mx.insert(mx.end(), {uint8_t(0), uint8_t(0), uint8_t(0), uint8_t(0)});
    mx.push_back(static_cast<uint8_t>(headerKey.size()));
    mx.push_back(static_cast<uint8_t>(headerIv.size()));
    mx.insert(mx.end(), headerKey.begin(), headerKey.end());
    mx.insert(mx.end(), headerIv.begin(), headerIv.end());
    mx.insert(mx.end(), wrapped.begin(), wrapped.end());
    return mx;
}

Bytes buildMx(const json& request) {
    std::string text = request.dump();
    return buildMxFromBody(Bytes(text.begin(), text.end()));
}

std::string postMx(httplib::Client& http, const Bytes& mx, int& status) {
    httplib::UploadFormData item;
    item.name = "mx";
    item.filename = "mx.bin";
    item.content.assign(mx.begin(), mx.end());
    item.content_type = "application/octet-stream";
    httplib::UploadFormDataItems items;
    items.push_back(std::move(item));
    auto res = http.Post("/api/gateway", items);
    if (!res) {
        status = -1;
        return "";
    }
    status = res->status;
    return res->body;
}

Reply decodeEnvelope(const std::string& body, const Bytes* k, const Bytes* iv, int httpStatus) {
    Reply r;
    r.httpStatus = httpStatus;
    r.rawBody = body;
    std::string envText = body;
    if (k && iv) {
        auto bin = base64Decode(body);
        if (!bin) {
            r.parseError = "response is not valid base64 (AES expected), head=" + body.substr(0, 80);
            return r;
        }
        auto dec = aesCbcDecrypt(*bin, *k, *iv);
        if (!dec) {
            r.parseError = "response AES decrypt failed";
            return r;
        }
        envText.assign(dec->begin(), dec->end());
    }
    json env = json::parse(envText, nullptr, false);
    if (env.is_discarded() || !env.is_object()) {
        r.parseError = "envelope is not a JSON object, head=" + envText.substr(0, 120);
        return r;
    }
    if (env.contains("protocol") && env["protocol"].is_string()) r.outerProtocol = env["protocol"].get<std::string>();
    if (!env.contains("packet")) {
        r.parseError = "envelope missing packet: " + envText.substr(0, 160);
        return r;
    }
    const auto& p = env["packet"];
    if (p.is_string()) {
        r.inner = json::parse(p.get<std::string>(), nullptr, false);
        if (r.inner.is_discarded()) {
            r.parseError = "packet string is not JSON";
            return r;
        }
    } else if (p.is_object()) {
        r.inner = p;
    } else {
        r.parseError = "packet has unexpected type";
        return r;
    }
    r.parsed = true;
    return r;
}

Reply decodeEnvelopePlain(const std::string& body, int httpStatus) { return decodeEnvelope(body, nullptr, nullptr, httpStatus); }

Reply sendRequest(httplib::Client& http, const json& req, const Bytes* aesKey = nullptr, const Bytes* aesIv = nullptr) {
    Bytes body;
    if (aesKey && aesIv) {
        std::string text = req.dump();
        auto enc = aesCbcEncrypt(Bytes(text.begin(), text.end()), *aesKey, *aesIv);
        if (!enc) {
            Reply r;
            r.parseError = "client AES encrypt failed";
            return r;
        }
        body = buildMxFromBody(*enc);
    } else {
        body = buildMx(req);
    }
    int status = 0;
    std::string respBody = postMx(http, body, status);
    return decodeEnvelope(respBody, aesKey, aesIv, status);
}

Reply api(httplib::Client& http, const Session* sess, int protocol, json fields = json::object(),
          const Bytes* aesKey = nullptr, const Bytes* aesIv = nullptr) {
    json req = fields.is_object() ? std::move(fields) : json::object();
    req["Protocol"] = protocol;
    if (sess && sess->accountId != 0) {
        req["SessionKey"] = json{{"AccountServerId", sess->accountId}, {"MxToken", sess->token}};
    }
    return sendRequest(http, req, aesKey, aesIv);
}

bool verifyReplyImpl(const Reply& r, int protocol, const char* file, int line) {
    ++gChecks;
    if (!r.parsed) {
        reportFail(std::string("gateway reply did not parse: ") + r.parseError + " (http " + std::to_string(r.httpStatus) + ")", file, line);
        return false;
    }
    std::string expected = protocolName(protocol);
    if (expected.empty()) expected = std::to_string(protocol);
    if (r.outerProtocol != expected) {
        reportFail("outer protocol mismatch: expected '" + expected + "' got '" + r.outerProtocol + "' inner=" + r.inner.dump().substr(0, 220), file, line);
        return false;
    }
    if (!r.inner.is_object() || !r.inner.contains("Protocol") || r.inner["Protocol"] != protocol) {
        reportFail("inner Protocol mismatch: expected " + std::to_string(protocol) + " inner=" + r.inner.dump().substr(0, 220), file, line);
        return false;
    }
    return true;
}

bool verifyErrorImpl(const Reply& r, int expectedCode, const char* file, int line) {
    ++gChecks;
    if (!r.parsed) {
        reportFail(std::string("error reply did not parse: ") + r.parseError + " (http " + std::to_string(r.httpStatus) + ")", file, line);
        return false;
    }
    if (r.outerProtocol != "Error") {
        reportFail("expected Error envelope, got '" + r.outerProtocol + "' inner=" + r.inner.dump().substr(0, 220), file, line);
        return false;
    }
    if (!r.inner.is_object() || r.inner.value("Protocol", 0) != -1) {
        reportFail("error inner Protocol must be -1, got " + r.inner.dump().substr(0, 220), file, line);
        return false;
    }
    int code = r.inner.value("ErrorCode", 0);
    if (code != expectedCode) {
        reportFail("error code mismatch: expected " + std::to_string(expectedCode) + " got " + std::to_string(code) + " inner=" + r.inner.dump(), file, line);
        return false;
    }
    if (!r.inner.contains("Reason") || !r.inner["Reason"].is_string() || r.inner["Reason"].get<std::string>().empty()) {
        reportFail("error packet missing non-empty Reason: " + r.inner.dump(), file, line);
        return false;
    }
    if (!r.inner.contains("ServerTimeTicks")) {
        reportFail("error packet missing ServerTimeTicks: " + r.inner.dump(), file, line);
        return false;
    }
    return true;
}

#define VERIFY_REPLY(r, proto) verifyReplyImpl((r), (proto), __FILE__, __LINE__)
#define VERIFY_ERROR(r, code) verifyErrorImpl((r), (code), __FILE__, __LINE__)

json makeCheckNexonFields(int64_t publisherId, const std::string& ticketToken, const Bytes& key, const Bytes& iv) {
    std::string ticket = std::to_string(publisherId) + "/" + ticketToken;
    json f;
    f["Protocol"] = 1014;
    f["EnterTicket"] = base64Encode(std::string_view(ticket));
    f["ClientGeneratedKey"] = base64Encode(key);
    f["ClientGeneratedIV"] = base64Encode(iv);
    return f;
}

Session createSession(httplib::Client& http, int64_t publisherId, const std::string& ticketToken = "token") {
    Bytes key = randomBytes(16);
    Bytes iv = randomBytes(16);
    Reply r = api(http, nullptr, 1014, makeCheckNexonFields(publisherId, ticketToken, key, iv));
    VERIFY_REPLY(r, 1014);
    Session s;
    if (!r.parsed) return s;
    s.accountId = r.inner.value("AccountId", 0LL);
    if (r.inner.contains("SessionKey") && r.inner["SessionKey"].is_object()) {
        s.token = r.inner["SessionKey"].value("MxToken", "");
    }
    if (s.accountId == 0 || s.token.empty()) {
        reportFail("createSession: missing AccountId/MxToken in response: " + r.inner.dump().substr(0, 300), __FILE__, __LINE__);
    }
    return s;
}

bool verifyRsaSha1Pkcs1(const std::string& pubPem, const Bytes& data, const Bytes& sig) {
    BIO* bio = BIO_new_mem_buf(pubPem.data(), static_cast<int>(pubPem.size()));
    if (!bio) return false;
    EVP_PKEY* pk = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pk) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = ctx != nullptr &&
              EVP_DigestVerifyInit(ctx, nullptr, EVP_sha1(), nullptr, pk) > 0 &&
              EVP_DigestVerifyUpdate(ctx, data.data(), data.size()) > 0 &&
              EVP_DigestVerifyFinal(ctx, sig.data(), sig.size()) == 1;
    if (ctx) EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return ok;
}

std::string bytesToString(const Bytes& b) { return std::string(b.begin(), b.end()); }

// ---------------------------------------------------------------------------
// Admin HTTP helpers
// ---------------------------------------------------------------------------

std::pair<int, std::string> httpGetRaw(httplib::Client& c, const std::string& path, const std::string& key = "") {
    httplib::Headers h;
    if (!key.empty()) h.emplace("X-Admin-Key", key);
    auto res = c.Get(path, h);
    if (!res) return {-1, ""};
    return {res->status, res->body};
}

std::pair<int, std::string> httpPostRaw(httplib::Client& c, const std::string& path, const std::string& body,
                                        const std::string& contentType = "application/json", const std::string& key = "") {
    httplib::Headers h;
    if (!key.empty()) h.emplace("X-Admin-Key", key);
    auto res = c.Post(path, h, body, contentType);
    if (!res) return {-1, ""};
    return {res->status, res->body};
}

std::pair<int, std::string> httpDeleteRaw(httplib::Client& c, const std::string& path, const std::string& key = "") {
    httplib::Headers h;
    if (!key.empty()) h.emplace("X-Admin-Key", key);
    auto res = c.Delete(path, h);
    if (!res) return {-1, ""};
    return {res->status, res->body};
}

json adminGetJson(httplib::Client& c, const std::string& path, int expected = 200, const std::string& key = "") {
    auto [status, body] = httpGetRaw(c, path, key);
    ++gChecks;
    if (status != expected) {
        reportFail("GET " + path + " status=" + std::to_string(status) + " expected=" + std::to_string(expected) + " body=" + body.substr(0, 220), __FILE__, __LINE__);
        return json::object();
    }
    json j = json::parse(body, nullptr, false);
    if (j.is_discarded()) {
        reportFail("GET " + path + " returned invalid JSON: " + body.substr(0, 220), __FILE__, __LINE__);
        return json::object();
    }
    return j;
}

json adminPostJson(httplib::Client& c, const std::string& path, const json& body, int expected = 200, const std::string& key = "") {
    auto [status, resp] = httpPostRaw(c, path, body.dump(), "application/json", key);
    ++gChecks;
    if (status != expected) {
        reportFail("POST " + path + " status=" + std::to_string(status) + " expected=" + std::to_string(expected) + " body=" + resp.substr(0, 260), __FILE__, __LINE__);
        return json::object();
    }
    json j = json::parse(resp, nullptr, false);
    if (j.is_discarded()) {
        reportFail("POST " + path + " returned invalid JSON: " + resp.substr(0, 220), __FILE__, __LINE__);
        return json::object();
    }
    return j;
}

json adminDeleteJson(httplib::Client& c, const std::string& path, int expected = 200, const std::string& key = "") {
    auto [status, resp] = httpDeleteRaw(c, path, key);
    ++gChecks;
    if (status != expected) {
        reportFail("DELETE " + path + " status=" + std::to_string(status) + " expected=" + std::to_string(expected) + " body=" + resp.substr(0, 220), __FILE__, __LINE__);
        return json::object();
    }
    json j = json::parse(resp, nullptr, false);
    if (j.is_discarded()) {
        reportFail("DELETE " + path + " returned invalid JSON: " + resp.substr(0, 220), __FILE__, __LINE__);
        return json::object();
    }
    return j;
}

// ---------------------------------------------------------------------------
// Unit tests: utilities & protocol tables
// ---------------------------------------------------------------------------

void testUtilAndProtocol() {
    for (size_t n : {size_t(0), size_t(1), size_t(2), size_t(3), size_t(16), size_t(100)}) {
        Bytes data = randomBytes(n);
        std::string enc = base64Encode(data);
        auto dec = base64Decode(enc);
        CHECK(dec.has_value());
        if (dec) CHECK(*dec == data);
    }
    CHECK(!base64Decode("!!!!").has_value());
    CHECK(!base64Decode("A").has_value());
    CHECK(base64Decode("").has_value());

    std::string md5b32 = base32Encode(md5(Bytes{'a'}));
    CHECK_EQ(md5b32.size(), (size_t)26);
    for (char c : md5b32) CHECK((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'));
    CHECK_EQ(base32Encode(Bytes{}).size(), (size_t)0);

    Bytes raw{0x00, 0x0f, 0xa5, 0xff};
    CHECK_EQ(hexEncode(raw), std::string("000fa5ff"));
    auto hd = hexDecode("000FA5FF");
    CHECK(hd.has_value());
    if (hd) CHECK(*hd == raw);
    CHECK(!hexDecode("0").has_value());
    CHECK(!hexDecode("zz").has_value());

    for (int i = 0; i < 5; ++i) {
        std::string g = randomGuid();
        CHECK_EQ(g.size(), (size_t)36);
        CHECK(g[8] == '-' && g[13] == '-' && g[18] == '-' && g[23] == '-');
    }

    CHECK_EQ(utf16le("12"), std::string("1\0" "2\0", 4));

    Bytes text{'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
    auto gz = gzipCompress(text);
    CHECK(!gz.empty());
    auto plain = gzipDecompress(gz);
    CHECK(plain.has_value());
    if (plain) CHECK(*plain == text);
    CHECK(!gzipDecompress(Bytes{1, 2, 3, 4}).has_value());
    CHECK(xorBytes(xorBytes(text, 0xD9), 0xD9) == text);

    int64_t v = 0;
    CHECK(parseInt64(json(42), v) && v == 42);
    CHECK(parseInt64(json("42"), v) && v == 42);
    CHECK(parseInt64(json(3.0), v) && v == 3);
    CHECK(!parseInt64(json("abc"), v));
    CHECK(!parseInt64(json(true), v));
    CHECK(!parseInt64(json(nullptr), v));

    {
        json ds = "2026-07-28T22:03:12";
        int64_t t = parseDateValue(ds, 0);
        CHECK(t > 0);
        CHECK_EQ(formatDate(t), std::string("2026-07-28T22:03:12"));
        int64_t maxT = parseDateValue(json("9999-12-31T23:59:59.9999999"), 0);
        CHECK_EQ(maxT, 253402300799LL);
        CHECK_EQ(formatDate(maxT), std::string("9999-12-31T23:59:59.9999999"));
        int64_t ticks = unixToNetTicks(t);
        CHECK(ticks % 10000000LL == 0);
        CHECK_EQ(parseDateValue(json(ticks), 0), t);
        CHECK_EQ(parseDateValue(json("garbage"), 777), 777);
        CHECK(unixToNetTicks(0) == 0);
    }

    CHECK(parseProtocolId(json("System_Version")) == 1);
    CHECK(parseProtocolId(json("system_version")) == 1);
    CHECK(parseProtocolId(json(7001)) == 7001);
    CHECK(parseProtocolId(json("7001")) == 7001);
    CHECK(!parseProtocolId(json("DefinitelyNotAProtocol")).has_value());
    CHECK(!parseProtocolId(json(true)).has_value());
    CHECK_EQ(protocolName(1014), std::string("Account_CheckNexon"));
    CHECK_EQ(protocolName(50001), std::string("Queuing_GetCryptoKeys"));
    CHECK(protocolName(999999).empty());

    CHECK(parseParcelType(json("Currency")) == 2);
    CHECK(parseParcelType(json("item")) == 4);
    CHECK(parseParcelType(json(33)) == 33);
    CHECK(!parseParcelType(json(34)).has_value());
    CHECK(!parseParcelType(json("Bogus")).has_value());

    CHECK(parseCurrencyType(json("Gem")) == 4);
    CHECK(parseCurrencyType(json("GemPaid")) == 2);
    CHECK(parseCurrencyType(json("gold")) == 1);
    CHECK(parseCurrencyType(json(29)) == 29);
    CHECK(!parseCurrencyType(json(31)).has_value());
    CHECK(!parseCurrencyType(json("NotACurrency")).has_value());

    CHECK_EQ(staticOpenConditionKeys().size(), staticOpenConditionValues().size());
    CHECK(staticOpenConditionKeys().size() > 50);
    {
        std::set<std::string> keys;
        for (const auto& k : staticOpenConditionKeys()) keys.insert(k);
        CHECK_EQ(keys.size(), staticOpenConditionKeys().size());
    }
    CHECK_EQ(staticOpenConditionKeys()[0], std::string("Shop"));
    CHECK_EQ(staticOpenConditionValues()[0], 0);
    CHECK_EQ(staticOpenConditionKeys()[8], std::string("WeekDungeon"));
    CHECK_EQ(staticOpenConditionValues()[8], 20);
    CHECK_EQ(staticOpenConditionKeys()[19], std::string("None"));
    CHECK_EQ(staticOpenConditionValues()[19], 21);
    CHECK_EQ(staticOpenConditionKeys()[37], std::string("EventMiniGame_1"));
    CHECK_EQ(staticOpenConditionValues()[37], 39);
    CHECK_EQ(staticOpenConditionKeys()[47], std::string("EliminateRaid"));
    CHECK_EQ(staticOpenConditionValues()[47], 50);
    CHECK_EQ(staticOpenConditionKeys()[54], std::string("Main_L_1_5"));
    CHECK_EQ(staticOpenConditionValues()[54], 58);

    CHECK_EQ(currencyKeys().size(), officialCurrencies().size());
    CHECK_EQ(currencyKeyIds().size(), officialCurrencies().size());
    CHECK_EQ(currencyUpdateTimeKeys().size() + 4, officialCurrencies().size());
    CHECK_EQ(currencyUpdateTimeKeyIds().size() + 4, officialCurrencies().size());
    CHECK(std::find(currencyKeys().begin(), currencyKeys().end(), "GemPaid") != currencyKeys().end());
    CHECK(std::find(currencyUpdateTimeKeys().begin(), currencyUpdateTimeKeys().end(), "Gold") == currencyUpdateTimeKeys().end());

    {
        CurrencyRow row;
        ensureCurrencyDefaults(row, 1700000000);
        EXPECT_INT(currencyDictJson(row.currency), "Gem", 0);
        ojson db = accountCurrencyDBJson(1, row, 1700000000);
        EXPECT_INT(db, "AccountLevel", 1);
        EXPECT_INT(db, "AcademyLocationRankSum", 1);
        CHECK(db["CurrencyDict"].is_object());
        CHECK_EQ(db["CurrencyDict"].size(), officialCurrencies().size());
        ojson ud = updateTimeDictJson(row.updateTime, 1700000000);
        CHECK_EQ(ud.size(), currencyUpdateTimeKeys().size());
        CHECK(!ud.contains("Gold"));
        CHECK(ud.contains("ActionPoint"));
    }

    {
        json arr = json::array({
            json{{"type", "Currency"}, {"id", "GemPaid"}, {"amount", 100}},
            json{{"type", 4}, {"id", 30001}, {"amount", 2}},
        });
        auto parsed = parseParcelRequests(arr.dump());
        CHECK_EQ(parsed.size(), (size_t)2);
        if (parsed.size() == 2) {
            CHECK(parsed[0].type == kParcelCurrency && parsed[0].id == kCurrencyGemPaid && parsed[0].amount == 100);
            CHECK(parsed[1].type == kParcelItem && parsed[1].id == 30001 && parsed[1].amount == 2);
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests: crypto
// ---------------------------------------------------------------------------

void testCryptoLocal(const std::filesystem::path& unitDir) {
    std::string pemPath = (unitDir / "unit_key.pem").generic_string();
    RsaKey rsa;
    CHECK(rsa.loadOrGenerate(pemPath, "", 2048));
    CHECK(rsa.valid());
    CHECK(std::filesystem::exists(pemPath));
    std::string pubPem = rsa.publicPem();
    CHECK(pubPem.find("BEGIN PUBLIC KEY") != std::string::npos);

    Bytes msg{'h', 'e', 'l', 'l', 'o'};
    auto sig = rsa.signSha1Pkcs1(msg);
    CHECK(sig.has_value());
    if (sig) CHECK(verifyRsaSha1Pkcs1(pubPem, msg, *sig));
    if (sig) CHECK(!verifyRsaSha1Pkcs1(pubPem, Bytes{'x', 'y'}, *sig));

    auto enc256 = rsa.encryptWithPublic(msg, RsaPadding::OaepSha256);
    CHECK(enc256.has_value());
    if (enc256) {
        auto dec = rsa.decryptClientMaterial(*enc256);
        CHECK(dec.has_value());
        if (dec) CHECK(*dec == msg);
    }
    auto encPkcs1 = rsa.encryptWithPublic(msg, RsaPadding::Pkcs1);
    CHECK(encPkcs1.has_value());
    if (encPkcs1) {
        auto dec = rsa.decryptGateway(*encPkcs1);
        CHECK(dec.has_value());
        if (dec) CHECK(*dec == msg);
    }

    Bytes plain{'p', 'l', 'a', 'i', 'n', ' ', 't', 'e', 'x', 't'};
    for (size_t keyLen : {size_t(16), size_t(24), size_t(32)}) {
        Bytes key = randomBytes(keyLen);
        Bytes iv = randomBytes(16);
        auto enc = aesCbcEncrypt(plain, key, iv);
        CHECK(enc.has_value());
        if (enc) {
            auto dec = aesCbcDecrypt(*enc, key, iv);
            CHECK(dec.has_value());
            if (dec) CHECK(*dec == plain);
        }
        CHECK(!aesCbcDecrypt(Bytes{1, 2, 3}, key, iv).has_value());
    }

    // AES-ECB / PKCS7 round-trip and the toy-SDK NPSN key derivation.
    {
        Bytes ek = randomBytes(16);
        auto enc = aesEcbEncrypt(ek, plain);
        CHECK(enc.has_value());
        if (enc) {
            auto dec = aesEcbDecrypt(ek, *enc);
            CHECK(dec.has_value());
            if (dec) CHECK(*dec == plain);
        }
        auto nk = npsnAes128Key(20790000042575535LL);
        CHECK(nk.has_value());
        if (nk) CHECK_EQ(nk->size(), (size_t)16);
        if (nk) {
            // Deterministic: same GUID yields the same key.
            auto nk2 = npsnAes128Key(20790000042575535LL);
            CHECK(nk2.has_value() && *nk == *nk2);
        }
    }

    Config cfg;
    cfg.dataDir = unitDir.generic_string();
    cfg.sqlCipherKey = "00112233445566778899aabbccddeeff";
    cfg.sqlCipherLicense = "SQLCIPHER-LICENSE";
    cfg.applyDefaults();
    AesSessionStore store(cfg.aesSessionsPath);
    store.load();
    SessionCryptoService svc(cfg, rsa, store);

    Bytes clientKey = randomBytes(16);
    Bytes clientIv = randomBytes(16);
    SessionCrypto sc;
    CHECK(svc.build(base64Encode(clientKey), base64Encode(clientIv), sc));
    {
        auto encKeyBin = base64Decode(sc.encryptedKey);
        auto encIvBin = base64Decode(sc.encryptedIv);
        CHECK(encKeyBin.has_value() && encIvBin.has_value());
        if (encKeyBin && encIvBin) {
            auto keyPlain = aesCbcDecrypt(*encKeyBin, clientKey, clientIv);
            CHECK(keyPlain.has_value());
            if (keyPlain) {
                auto serverKey = base64Decode(bytesToString(*keyPlain));
                CHECK(serverKey.has_value() && serverKey->size() == 16);
            }
            auto ivPlain = aesCbcDecrypt(*encIvBin, clientKey, clientIv);
            CHECK(ivPlain.has_value());
            if (ivPlain) {
                auto serverIv = base64Decode(bytesToString(*ivPlain));
                CHECK(serverIv.has_value() && serverIv->size() == 16);
            }
            auto sigKey = base64Decode(sc.signedKey);
            auto sigIv = base64Decode(sc.signedIv);
            CHECK(sigKey.has_value() && sigIv.has_value());
            if (sigKey) CHECK(verifyRsaSha1Pkcs1(pubPem, *encKeyBin, *sigKey));
            if (sigIv) CHECK(verifyRsaSha1Pkcs1(pubPem, *encIvBin, *sigIv));
        }
        auto sqlKeyBin = base64Decode(sc.encryptedSqlCipherKey);
        auto sqlLicBin = base64Decode(sc.encryptedSqlCipherLicense);
        CHECK(sqlKeyBin.has_value() && sqlLicBin.has_value());
        if (sqlKeyBin) {
            auto p = aesCbcDecrypt(*sqlKeyBin, clientKey, clientIv);
            CHECK(p.has_value());
            if (p) {
                auto keyBytes = base64Decode(bytesToString(*p));
                auto expected = hexDecode("00112233445566778899aabbccddeeff");
                CHECK(keyBytes.has_value() && expected.has_value());
                if (keyBytes && expected) CHECK(*keyBytes == *expected);
            }
        }
        if (sqlLicBin) {
            auto p = aesCbcDecrypt(*sqlLicBin, clientKey, clientIv);
            CHECK(p.has_value());
            if (p) CHECK_EQ(bytesToString(*p), std::string("SQLCIPHER-LICENSE"));
        }
        auto candidates = store.candidates();
        CHECK_EQ(candidates.size(), (size_t)1);
        if (!candidates.empty()) {
            CHECK(candidates[0].key == clientKey && candidates[0].iv == clientIv);
        }
    }

    {
        Bytes rkey = randomBytes(16);
        Bytes riv = randomBytes(16);
        auto ek = rsa.encryptWithPublic(rkey, RsaPadding::OaepSha256);
        auto ei = rsa.encryptWithPublic(riv, RsaPadding::OaepSha256);
        CHECK(ek.has_value() && ei.has_value());
        if (ek && ei) {
            SessionCrypto sc2;
            CHECK(svc.build(base64Encode(*ek), base64Encode(*ei), sc2));
            auto bin = base64Decode(sc2.encryptedKey);
            auto dec = bin ? aesCbcDecrypt(*bin, rkey, riv) : std::nullopt;
            CHECK(dec.has_value());
            if (dec) {
                auto serverKey = base64Decode(bytesToString(*dec));
                CHECK(serverKey.has_value() && serverKey->size() == 16);
            }
            CHECK_EQ(store.candidates().size(), (size_t)2);
        }
    }

    {
        SessionCrypto bad;
        CHECK(!svc.build("", base64Encode(clientIv), bad));
        CHECK(!svc.build(base64Encode(Bytes{1, 2, 3}), base64Encode(clientIv), bad));
        CHECK(!svc.build(base64Encode(clientKey), base64Encode(Bytes{1, 2, 3, 4}), bad));
        CHECK(!svc.build(base64Encode(randomBytes(5)), base64Encode(clientIv), bad));
    }
}

// ---------------------------------------------------------------------------
// Integration: HTTP surface & gateway errors
// ---------------------------------------------------------------------------

void testGatewayHttpSurface(httplib::Client& http, App& app) {
    {
        auto res = http.Get("/Queuing/Ping");
        ++gChecks;
        if (!res || res->status != 200) reportFail("GET /Queuing/Ping failed", __FILE__, __LINE__);
        else CHECK_EQ(res->body, std::string("Pong"));
    }
    {
        auto res = http.Get("/api/gateway");
        ++gChecks;
        if (!res || res->status != 200) reportFail("GET /api/gateway failed", __FILE__, __LINE__);
        else CHECK(res->body.empty());
    }
    {
        auto res = http.Get("/");
        ++gChecks;
        if (!res || res->status != 200) reportFail("GET / failed", __FILE__, __LINE__);
        else {
            CHECK(res->body.find("Millennium Server") != std::string::npos);
            CHECK(res->body.find("/api/gateway") != std::string::npos);
            CHECK(res->body.find("/Queuing/Ping") != std::string::npos);
        }
    }
    {
        auto res = http.Get("/assets/logo.png");
        if (std::filesystem::exists("assets/logo.png")) {
            ++gChecks;
            if (!res || res->status != 200) reportFail("GET /assets/logo.png failed", __FILE__, __LINE__);
            else CHECK(res->body.size() > 8 && static_cast<unsigned char>(res->body[0]) == 0x89 && res->body[1] == 'P' && res->body[2] == 'N' && res->body[3] == 'G');
        } else {
            CHECK(res && res->status == 404);
        }
    }
    {
        auto csv = http.Get("/com.nexon.bluearchive/server_config/Test.csv");
        ++gChecks;
        if (!csv || csv->status != 200) reportFail("server_config csv failed", __FILE__, __LINE__);
        else CHECK(csv->body.empty());
        auto live = http.Get("/com.nexon.bluearchive/server_config/Test_Live.json");
        ++gChecks;
        if (!live || live->status != 200) reportFail("server_config live json failed", __FILE__, __LINE__);
        else {
            json j = json::parse(live->body, nullptr, false);
            if (!j.is_object()) reportFail("server_config live json not object", __FILE__, __LINE__);
            else {
                EXPECT_STR(j, "DefaultConnectionGroup", app.config().defaultConnectionGroup);
                EXPECT_STR(j, "DefaultConnectionMode", app.config().defaultConnectionMode);
                EXPECT_STR(j, "desc", app.config().gameVersion);
                CHECK(j.contains("ConnectionGroupsJson"));
                if (j.contains("ConnectionGroupsJson") && j["ConnectionGroupsJson"].is_string()) {
                    json groups = json::parse(j["ConnectionGroupsJson"].get<std::string>(), nullptr, false);
                    CHECK(groups.is_array() && !groups.empty());
                    if (groups.is_array() && !groups.empty()) {
                        const json& first = groups[0];
                        CHECK(first.contains("ApiUrl") && first["ApiUrl"].is_string());
                        if (first.contains("ApiUrl") && first["ApiUrl"].is_string()) {
                            std::string api = first["ApiUrl"].get<std::string>();
                            CHECK(api.find("127.0.0.1") != std::string::npos);
                            CHECK(api.find("/api/") != std::string::npos);
                        }
                        CHECK(first.contains("GatewayUrl") && first["GatewayUrl"].is_string());
                    }
                }
            }
        }
        auto missing = http.Get("/com.nexon.bluearchive/server_config/Test_Live.txt");
        ++gChecks;
        if (!missing || missing->status != 404) reportFail("server_config txt expected 404", __FILE__, __LINE__);
        auto steam = http.Get("/com.nexon.bluearchivesteam/server_config/Test.csv");
        ++gChecks;
        if (!steam || steam->status != 200) reportFail("steam server_config csv failed", __FILE__, __LINE__);
    }
    {
        auto log = http.Post("/log", "hello log", "text/plain");
        CHECK(log && log->status == 200);
    }
    {
        auto res = http.Post("/api/gateway", "no file", "text/plain");
        ++gChecks;
        if (!res || res->status != 400) reportFail("POST /api/gateway without mx expected 400", __FILE__, __LINE__);
        else CHECK(res->body.find("Expecting an mx file") != std::string::npos);
    }

    {
        Reply r = sendRequest(http, json{{"Protocol", 1}});
        CHECK(VERIFY_REPLY(r, 1));
        if (r.parsed) {
            EXPECT_INT(r.inner, "CurrentVersion", app.config().authCurrentVersion);
            CHECK(r.inner.contains("ServerTimeTicks"));
            if (r.inner.contains("ServerTimeTicks")) {
                int64_t ticks = r.inner["ServerTimeTicks"].get<int64_t>();
                CHECK(ticks > 0 && ticks % 10000000LL == 0);
            }
            CHECK(!r.inner.contains("ServerNotification"));
            CHECK(!r.inner.contains("SessionKey"));
            CHECK(!r.inner.contains("AccountId"));
        }
    }
    {
        Reply r = sendRequest(http, json{{"protocol", "system_version"}});
        CHECK(VERIFY_REPLY(r, 1));
    }
    {
        Bytes bad(20, 0xAB);
        int st = 0;
        std::string body = postMx(http, bad, st);
        Reply r = decodeEnvelopePlain(body, st);
        CHECK(VERIFY_ERROR(r, 500));
    }
    {
        Bytes bad{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3};
        int st = 0;
        Reply r = decodeEnvelopePlain(postMx(http, bad, st), st);
        CHECK(VERIFY_ERROR(r, 500));
    }
    {
        Reply r = sendRequest(http, json{{"foo", 1}});
        CHECK(VERIFY_ERROR(r, 500));
    }
    {
        Reply r = sendRequest(http, json{{"Protocol", 999999}});
        CHECK(VERIFY_ERROR(r, 500));
    }
    {
        json flat = json{{"Protocol", 1}};
        json env = json{{"protocol", 1}, {"packet", flat.dump()}};
        Reply r = sendRequest(http, env);
        CHECK(VERIFY_REPLY(r, 1));
    }
}

// ---------------------------------------------------------------------------
// Unit: client metadata gateway-key patching
// ---------------------------------------------------------------------------

void testClientPatch(const std::filesystem::path& unitDir) {
    // splitGatewayKeyChunks accepts exactly a normalized 4096-bit PEM.
    {
        std::string keyPath = (unitDir / "clientpatch_key.pem").generic_string();
        RsaKey rsa;
        CHECK(rsa.loadOrGenerate(keyPath, "", 4096));
        std::string pub = rsa.publicPem();
        // normalize: CRLF -> LF, trim trailing newline
        size_t pos = 0;
        while ((pos = pub.find("\r\n", pos)) != std::string::npos) { pub.replace(pos, 2, "\n"); ++pos; }
        while (!pub.empty() && pub.back() == '\n') pub.pop_back();
        auto chunks = splitGatewayKeyChunks(pub);
        CHECK(chunks.has_value());
        if (chunks) {
            CHECK_EQ((*chunks)[0].size(), (size_t)272);
            CHECK_EQ((*chunks)[1].size(), (size_t)272);
            CHECK_EQ((*chunks)[2].size(), (size_t)255);
        }
        CHECK(!splitGatewayKeyChunks("short").has_value());
    }

    // If the real client is installed, verify locate/patch/restore round-trips in memory.
    const std::string metadataPath =
        "D:/SteamLibrary/steamapps/common/BlueArchive/BlueArchive_Data/il2cpp_data/Metadata/global-metadata.dat";
    if (!std::filesystem::exists(metadataPath)) {
        return;  // game not installed at the expected path; nothing to verify
    }
    std::ifstream in(metadataPath, std::ios::binary);
    if (!in) return;
    Bytes original((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    Bytes data = original;

    auto locations = locateOfficialGatewayKey(data);
    // 实时客户端文件可能处于"已打补丁"状态（含我们的 key），此时官方 needle 不存在。
    // 这不是代码缺陷，跳过对实时文件的往返校验（内存构造用例已覆盖逻辑）。
    if (!locations) {
        return;
    }

    std::string keyPath = (unitDir / "clientpatch_key2.pem").generic_string();
    RsaKey rsa;
    CHECK(rsa.loadOrGenerate(keyPath, "", 4096));
    std::string pub = rsa.publicPem();
    size_t pos = 0;
    while ((pos = pub.find("\r\n", pos)) != std::string::npos) { pub.replace(pos, 2, "\n"); ++pos; }
    while (!pub.empty() && pub.back() == '\n') pub.pop_back();
    auto chunks = splitGatewayKeyChunks(pub);
    CHECK(chunks.has_value());
    if (!chunks) return;

    std::array<GatewayKeyChunk, 3> backup{};
    int written = patchGatewayKey(data, *chunks, backup);
    CHECK_EQ(written, 3);
    if (written == 3) {
        // The three holes now carry our key, not the official one.
        CHECK(!locateOfficialGatewayKey(data).has_value());
        // Restore returns the exact original bytes.
        restoreGatewayKey(data, backup);
        CHECK(data == original);
    }
}

void testGamescalePatch() {
    // 构造一段含 base URL 字符串（null 结尾）的合成数据，验证补丁命中 + 还原。
    const char* urls[] = {
        "https://public.api.nexon.com/ias/live/public",
        "https://public.api.nexon.com/ims",
        "https://signin.nexon.com",
        "https://public.api.nexon.com",
    };
    Bytes data;
    // 前面塞点噪声
    for (int i = 0; i < 137; ++i) data.push_back(static_cast<uint8_t>(i & 0xff));
    for (const char* u : urls) {
        for (const char* c = u; *c; ++c) data.push_back(static_cast<uint8_t>(*c));
        data.push_back(0);
    }
    Bytes original = data;

    auto targets = gamescalePatchTargets("127.0.0.1", 8080);
    // 过滤出本用例用到的 needle，避免命中噪声之外的其它串（这里数据只含上述四条）。
    std::vector<GamescalePatchTarget> subset;
    for (const auto& t : targets) {
        for (const char* u : urls) if (t.needle == u) { subset.push_back(t); break; }
    }
    auto entries = applyGamescalePatches(data, subset);
    CHECK_EQ(entries.size(), (size_t)4);

    // 打补丁后，原始串（含 null）不再存在。
    Bytes probe = {'h','t','t','p','s',':','/','/','s','i','g','n','i','n','.','n','e','x','o','n','.','c','o','m',0};
    bool stillThere = false;
    for (size_t i = 0; i + probe.size() <= data.size(); ++i)
        if (std::memcmp(data.data() + i, probe.data(), probe.size()) == 0) { stillThere = true; break; }
    CHECK(!stillThere);

    // 还原后逐字节相等。
    restoreGamescalePatches(data, entries);
    CHECK(data == original);
}

// ---------------------------------------------------------------------------
// Integration: SDK / platform bootstrap endpoints
// ---------------------------------------------------------------------------

void testSdkBootstrapEndpoints(httplib::Client& http) {
    // config.na na_time_sync
    {
        auto r = http.Get("/v2/configurations/na_time_sync");
        ++gChecks;
        if (!r || r->status != 200) reportFail("GET /v2/configurations/na_time_sync failed", __FILE__, __LINE__);
        else {
            json j = json::parse(r->body, nullptr, false);
            if (!j.is_object()) reportFail("na_time_sync not object", __FILE__, __LINE__);
            else {
                EXPECT_INT(j, "errorCode", 0);
                EXPECT_STR(j, "errorText", "Success");
                CHECK(j.contains("result") && j["result"].is_object());
                if (j.contains("result") && j["result"].is_object()) {
                    EXPECT_INT(j["result"], "timestampSec", unixNow());
                    CHECK(j["result"].contains("datetime") && j["result"]["datetime"].is_string());
                    CHECK(j["result"]["datetime"].get<std::string>().find('T') != std::string::npos);
                }
            }
        }
    }
    // root-level /na_time_sync fallback
    {
        auto r = http.Get("/na_time_sync");
        ++gChecks;
        if (!r || r->status != 200) reportFail("GET /na_time_sync failed", __FILE__, __LINE__);
        else {
            json j = json::parse(r->body, nullptr, false);
            if (j.is_object() && j.contains("result") && j["result"].is_object()) {
                CHECK(j["result"].contains("serverTime"));
            }
        }
    }
    // na_grclist_query
    {
        auto r = http.Get("/v2/configurations/na_grclist_query");
        ++gChecks;
        if (!r || r->status != 200) reportFail("GET na_grclist_query failed", __FILE__, __LINE__);
        else {
            json j = json::parse(r->body, nullptr, false);
            if (j.is_object() && j.contains("result") && j["result"].is_object()) {
                CHECK(j["result"].contains("list") && j["result"]["list"].is_array());
                CHECK(j["result"].contains("grcList") && j["result"]["grcList"].is_array());
            }
        }
    }
    // gtable
    {
        auto r = http.Get("/gid/2079.json");
        ++gChecks;
        if (!r || r->status != 200) reportFail("GET /gid/2079.json failed", __FILE__, __LINE__);
        else {
            json j = json::parse(r->body, nullptr, false);
            if (!j.is_object()) reportFail("gtable not object", __FILE__, __LINE__);
            else {
                EXPECT_INT(j, "ToyServiceId", 2079);
                EXPECT_STR(j, "StrEnvType", "LIVE");
                EXPECT_STR(j, "GameReleaseStatus", "released");
                EXPECT_STR(j, "GameNameEn", "Blue Archive");
                EXPECT_STR(j, "Gid", "2079");
                CHECK(j.contains("LastModified") && j["LastModified"].is_object());
                CHECK(j.contains("Created") && j["Created"].is_object());
            }
        }
    }
    // Steam app details
    {
        auto r = http.Get("/api/appdetails?appids=3557620");
        ++gChecks;
        if (!r || r->status != 200) reportFail("GET /api/appdetails failed", __FILE__, __LINE__);
        else {
            json j = json::parse(r->body, nullptr, false);
            if (j.is_object() && j.contains("3557620") && j["3557620"].is_object()) {
                const json& d = j["3557620"];
                EXPECT_BOOL(d, "success", true);
                if (d.contains("data") && d["data"].is_object()) {
                    EXPECT_BOOL(d["data"], "is_free", true);
                    EXPECT_STR(d["data"], "name", "Blue Archive");
                }
            } else {
                reportFail("appdetails missing appid key", __FILE__, __LINE__);
            }
        }
    }
    // country
    {
        auto r = http.Get("/toy/v2/country");
        ++gChecks;
        if (!r || r->status != 200) reportFail("GET /toy/v2/country failed", __FILE__, __LINE__);
        else {
            json j = json::parse(r->body, nullptr, false);
            if (j.is_object()) CHECK(j.contains("CountryCode") && j["CountryCode"].is_string());
        }
    }
    // push policy
    {
        auto r = http.Get("/toy-push/live/sdk/push/policy?svcID=2079&npToken=tok");
        ++gChecks;
        if (!r || r->status != 200) reportFail("GET push policy failed", __FILE__, __LINE__);
        else {
            json j = json::parse(r->body, nullptr, false);
            if (j.is_object()) {
                EXPECT_STR(j, "svcID", "2079");
                EXPECT_STR(j, "npToken", "tok");
            }
        }
        auto r2 = http.Get("/toy-push/live/sdk/push/policy");
        ++gChecks;
        if (!r2 || r2->status != 200) reportFail("GET push policy (no query) failed", __FILE__, __LINE__);
    }
    // stream processor proxy and last-login
    {
        auto r = http.Post("/stream-processor-proxy/ap-northeast-1/client.all.secure", "", "text/plain");
        CHECK(r && r->status == 200);
        auto r2 = http.Post("/sdk-api/user-meta/last-login", "", "text/plain");
        CHECK(r2 && r2->status == 200);
    }
}

// ---------------------------------------------------------------------------
// Integration: toy SDK endpoints & NPSN crypto
// ---------------------------------------------------------------------------

void testToyEndpoints(httplib::Client& http, App& app) {
    auto postToy = [&](const char* path) -> std::pair<bool, std::string> {
        auto r = http.Post(std::string("/toy/sdk/") + path, "", "application/x-www-form-urlencoded");
        if (!r) return {false, ""};
        return {true, r->body};
    };

    // signInWithTicket answers in plain JSON with the account GUID.
    {
        auto [ok, body] = postToy("signInWithTicket.nx");
        CHECK(ok);
        json j = json::parse(body, nullptr, false);
        CHECK(j.is_object());
        if (j.is_object()) {
            EXPECT_INT(j, "errorCode", 0);
            CHECK(j.contains("result") && j["result"].is_object());
            if (j.contains("result") && j["result"].is_object()) {
                const json& r = j["result"];
                EXPECT_STR(r, "guid", "20790000042575535");
                EXPECT_STR(r, "npSN", "20790000042575535");
                CHECK(r.contains("npToken") && r["npToken"].is_string() && !r["npToken"].get<std::string>().empty());
                CHECK(r.contains("sessionToken") && r["sessionToken"].is_string() && !r["sessionToken"].get<std::string>().empty());
                EXPECT_INT(r, "isNewUser", 0);
                EXPECT_INT(r, "loginResultType", 1);
                CHECK(r.contains("termsAgree") && r["termsAgree"].is_array());
            }
        }
    }

    // enterToy returns gtable_url pointing back at this server.
    {
        auto [ok, body] = postToy("enterToy.nx");
        CHECK(ok);
        json j = json::parse(body, nullptr, false);
        if (j.is_object() && j.contains("result") && j["result"].is_object()) {
            const json& r = j["result"];
            CHECK(r.contains("gtable_url") && r["gtable_url"].is_string());
            if (r.contains("gtable_url") && r["gtable_url"].is_string()) {
                CHECK(r["gtable_url"].get<std::string>().find("/gid/2079.json") != std::string::npos);
            }
            CHECK(r.contains("service") && r["service"].is_object());
            if (r.contains("service") && r["service"].is_object()) {
                EXPECT_STR(r["service"], "title", "Blue Archive");
            }
        }
    }

    // terms
    {
        auto [ok, body] = postToy("terms.nx");
        CHECK(ok);
        json j = json::parse(body, nullptr, false);
        if (j.is_object() && j.contains("result") && j["result"].is_object()) {
            CHECK(j["result"].contains("terms") && j["result"]["terms"].is_array());
        }
    }

    // getCountry / getPromotion fall back to plaintext when no shared key is set.
    {
        auto [ok, body] = postToy("getCountry.nx");
        CHECK(ok);
        json j = json::parse(body, nullptr, false);
        if (j.is_object()) EXPECT_INT(j, "errorCode", -2);
        auto [ok2, body2] = postToy("getPromotion.nx");
        CHECK(ok2);
        json j2 = json::parse(body2, nullptr, false);
        if (j2.is_object()) EXPECT_INT(j2, "errorCode", 0);
    }

    // NPSN family returns AES-128-ECB ciphertext that decrypts with the derived key.
    {
        auto key = npsnAes128Key(20790000042575535LL);
        CHECK(key.has_value());
        for (const char* path : {"getPolicyList.nx", "getUserInfo.nx", "getTermsList.nx", "logoutSVC.nx"}) {
            auto [ok, body] = postToy(path);
            CHECK_MSG(ok, path);
            Bytes cipher(body.begin(), body.end());
            CHECK_MSG(!cipher.empty() && cipher.size() % 16 == 0, path);
            auto dec = key ? aesEcbDecrypt(*key, cipher) : std::nullopt;
            CHECK_MSG(dec.has_value(), path);
            if (dec) {
                std::string plain(dec->begin(), dec->end());
                json j = json::parse(plain, nullptr, false);
                CHECK_MSG(j.is_object() && j.value("errorCode", -1) == 0, path);
                if (j.is_object() && j.contains("result") && j["result"].is_object()) {
                    CHECK_MSG(j["result"].contains("policyList") && j["result"]["policyList"].is_array(), path);
                }
            }
        }
    }

    // With a shared key configured, getPromotion is actually AES-ECB encrypted.
    {
        const char* hexKey = "00112233445566778899aabbccddeeff";
        app.config().toySharedAesKeyHex = hexKey;
        auto [ok, body] = postToy("getPromotion.nx");
        CHECK(ok);
        CHECK(!body.empty() && body[0] != '{');
        auto keyBytes = hexDecode(hexKey);
        CHECK(keyBytes.has_value());
        if (keyBytes) {
            Bytes cipher(body.begin(), body.end());
            auto dec = aesEcbDecrypt(*keyBytes, cipher);
            CHECK(dec.has_value());
            if (dec) {
                std::string plain(dec->begin(), dec->end());
                json j = json::parse(plain, nullptr, false);
                if (j.is_object()) EXPECT_INT(j, "errorCode", 0);
            }
        }
        app.config().toySharedAesKeyHex = "";
    }
}

// ---------------------------------------------------------------------------
// Integration: IAS / IMS login-link endpoints
// ---------------------------------------------------------------------------

void testIasEndpoints(httplib::Client& http) {
    auto postIas = [&](const char* path) -> json {
        auto r = http.Post(path, "", "application/json");
        if (!r) return json::object();
        return json::parse(r->body, nullptr, false);
    };

    // login/link mints and remembers a web token + ticket.
    {
        json j = postIas("/v2/login/link");
        CHECK(j.is_object());
        if (j.is_object()) {
            EXPECT_STR(j, "status", "success");
            EXPECT_STR(j, "uid", "1538019770");
            EXPECT_STR(j, "local_session_type", "arena");
            EXPECT_STR(j, "local_session_user_id", "76561198676230977");
            CHECK(j.contains("web_token") && j["web_token"].is_string() && !j["web_token"].get<std::string>().empty());
            CHECK(j.contains("ticket") && j["ticket"].is_string() && !j["ticket"].get<std::string>().empty());
            CHECK(j.contains("links") && j["links"].is_array() && j["links"].size() == 1);
            if (j.contains("links") && j["links"].is_array() && j["links"].size() == 1) {
                const json& link = j["links"][0];
                EXPECT_STR(link, "guid", "20790000042575535");
                CHECK(link.contains("isPrimary") && link["isPrimary"].is_boolean() && link["isPrimary"].get<bool>());
                CHECK(link.contains("game_data") && link["game_data"].is_object());
            }
        }
    }

    // issue/game-token/by-ticket returns a game_token (error_code must be numeric 0).
    {
        json j = postIas("/v1/issue/game-token/by-ticket");
        CHECK(j.is_object());
        if (j.is_object()) {
            EXPECT_INT(j, "error_code", 0);
            EXPECT_INT(j, "errorCode", 0);
            EXPECT_STR(j, "guid", "20790000042575535");
            CHECK(j.contains("game_token") && j["game_token"].is_string() && !j["game_token"].get<std::string>().empty());
            CHECK(j.contains("gameToken") && j["gameToken"] == j["game_token"]);
            EXPECT_STR(j, "access_token_type", "game_token");
        }
    }

    // v3 issue/ticket/by-web-token echoes the remembered ticket.
    {
        json first = postIas("/v2/login/link");
        std::string tok1 = first.value("ticket", "");
        json j = postIas("/v3/issue/ticket/by-web-token");
        CHECK(j.is_object());
        if (j.is_object()) {
            CHECK(j.contains("ticket") && j["ticket"].is_string() && !j["ticket"].get<std::string>().empty());
        }
        (void)tok1;
    }

    // primary link carries the string fields the native SDK requires.
    {
        json j = postIas("/v1/link/account/platform/primary");
        CHECK(j.is_object());
        if (j.is_object()) {
            EXPECT_INT(j, "code", 0);
            CHECK(j.contains("trace_id") && j["trace_id"].is_string());
            CHECK(j.contains("token") && j["token"].is_string());
            CHECK(j.contains("ticket") && j["ticket"].is_string());
            CHECK(j.contains("web_token") && j["web_token"].is_string());
            EXPECT_STR(j, "token_type", "Bearer");
            EXPECT_STR(j, "primary_platform_type", "STEAM");
            EXPECT_STR(j, "primary_platform_user_id", "76561198676230977");
            EXPECT_STR(j, "guid", "20790000042575535");
            CHECK(j.contains("links") && j["links"].is_array() && j["links"].size() >= 1);
        }
        // IMS variant answers too.
        json ims = postIas("/ims/public/v1/link/account/platform/primary");
        CHECK(ims.is_object() && ims.value("code", -1) == 0);
    }

    // verify game token
    {
        json j = postIas("/v1/verify/game-token");
        CHECK(j.is_object());
        if (j.is_object()) {
            EXPECT_STR(j, "status", "success");
            EXPECT_STR(j, "uid", "1538019770");
        }
    }

    // catch-all for an unknown IAS path still returns a success envelope.
    {
        json j = postIas("/ias/live/public/v1/whatever");
        CHECK(j.is_object());
        if (j.is_object()) EXPECT_STR(j, "status", "success");
    }
}

// ---------------------------------------------------------------------------
// Integration: full login chain (SDK bootstrap -> toy -> IAS -> gateway)
// ---------------------------------------------------------------------------

void testLoginChain(httplib::Client& http, App& app) {
    auto get = [&](const char* path) -> json {
        auto r = http.Get(path);
        if (!r) return json::object();
        return json::parse(r->body, nullptr, false);
    };
    auto post = [&](const char* path) -> json {
        auto r = http.Post(path, "", "application/json");
        if (!r) return json::object();
        return json::parse(r->body, nullptr, false);
    };

    // 1. SDK bootstrap.
    json sync = get("/v2/configurations/na_time_sync");
    CHECK(sync.is_object() && sync.value("errorCode", -1) == 0);
    json gtable = get("/gid/2079.json");
    CHECK(gtable.is_object() && gtable.value("ToyServiceId", 0) == 2079);

    // 2. toy enter + sign-in.
    json enter = post("/toy/sdk/enterToy.nx");
    CHECK(enter.is_object());
    if (enter.is_object()) {
        CHECK(enter.contains("result") && enter["result"].is_object());
        if (enter.contains("result") && enter["result"].is_object()) {
            CHECK(enter["result"].contains("gtable_url") && enter["result"]["gtable_url"].is_string());
        }
    }
    json signin = post("/toy/sdk/signInWithTicket.nx");
    CHECK(signin.is_object());
    std::string guid = signin.value("result", json::object()).value("guid", "");
    std::string npSn = signin.value("result", json::object()).value("npSN", "");
    CHECK_EQ(guid, std::string("20790000042575535"));
    CHECK_EQ(npSn, std::string("20790000042575535"));

    // 3. NPSN-protected getPolicyList decrypts to a valid envelope.
    {
        auto r = http.Post("/toy/sdk/getPolicyList.nx", "", "application/x-www-form-urlencoded");
        CHECK(r != nullptr && r->status == 200);
        if (r) {
            Bytes cipher(r->body.begin(), r->body.end());
            auto key = npsnAes128Key(20790000042575535LL);
            auto dec = key ? aesEcbDecrypt(*key, cipher) : std::nullopt;
            CHECK(dec.has_value());
            if (dec) {
                std::string plain(dec->begin(), dec->end());
                json j = json::parse(plain, nullptr, false);
                CHECK(j.is_object() && j.value("errorCode", -1) == 0);
            }
        }
    }

    // 4. IAS link -> ticket -> game token.
    json link = post("/v2/login/link");
    CHECK(link.is_object() && link.value("status", "") == "success");
    std::string webToken = link.value("web_token", "");
    std::string ticket = link.value("ticket", "");
    CHECK(!webToken.empty());
    CHECK(!ticket.empty());
    json gt = post("/v1/issue/game-token/by-ticket");
    CHECK(gt.is_object() && gt.value("game_token", "") != "");
    json primary = post("/v1/link/account/platform/primary");
    CHECK(primary.is_object() && primary.value("guid", "") == "20790000042575535");

    // 5. Gateway handshake using the ticket the SDK chain produced.
    {
        Bytes ck = randomBytes(16);
        Bytes cvi = randomBytes(16);
        Reply q = sendRequest(http, json{{"Protocol", 50001},
                                         {"ClientGeneratedKey", base64Encode(ck)},
                                         {"ClientGeneratedIV", base64Encode(cvi)}});
        CHECK(VERIFY_REPLY(q, 50001));

        // EnterTicket = base64("<npSn>/<token>"); the server mints the account from it.
        std::string enterTicket = base64Encode(std::string_view(npSn + "/millennium-login"));
        Reply cn = sendRequest(http, json{{"Protocol", 1014},
                                          {"EnterTicket", enterTicket},
                                          {"ClientGeneratedKey", base64Encode(ck)},
                                          {"ClientGeneratedIV", base64Encode(cvi)}});
        CHECK(VERIFY_REPLY(cn, 1014));
        if (cn.parsed) {
            int64_t accountId = cn.inner.value("AccountId", 0LL);
            std::string token = cn.inner.value("SessionKey", json::object()).value("MxToken", "");
            CHECK(accountId > 0);
            CHECK(!token.empty());
            Session sess{accountId, token};
            Reply auth = api(http, &sess, 1002);
            CHECK(VERIFY_REPLY(auth, 1002));
            if (auth.parsed) {
                CHECK(auth.inner.contains("AccountDB") && auth.inner["AccountDB"].is_object());
                EXPECT_INT(auth.inner["AccountDB"], "ServerId", accountId);
            }
        }
    }

    (void)app;
}

// ---------------------------------------------------------------------------
// Integration: gameplay write handlers (favorites, item lock/sell, lobby mode)
// ---------------------------------------------------------------------------

void testGameplayWrites(httplib::Client& http, App& app) {
    Session s = createSession(http, 800011, "gameplay-token");
    if (s.accountId == 0) return;
    const std::string base = "/api/admin/accounts/" + std::to_string(s.accountId);

    // Seed a character and an item via the admin parcel endpoint.
    int64_t charServerId = 0;
    int64_t itemServerId = 0;
    {
        json r = adminPostJson(http, base + "/items", json{{"uniqueId", 10011}, {"amount", 1}, {"parcelType", "Character"}});
        if (r.contains("result") && r["result"].is_object() && r["result"].contains("CharacterDBs") &&
            r["result"]["CharacterDBs"].is_array() && !r["result"]["CharacterDBs"].empty()) {
            charServerId = r["result"]["CharacterDBs"][0].value("ServerId", 0LL);
        }
        json r2 = adminPostJson(http, base + "/items", json{{"uniqueId", 50011}, {"amount", 3}});
        if (r2.contains("result") && r2["result"].is_object() && r2["result"].contains("ItemDBs") &&
            r2["result"]["ItemDBs"].is_object() && !r2["result"]["ItemDBs"].empty()) {
            // ItemDBs is keyed by the numeric server id (as a string).
            auto k = r2["result"]["ItemDBs"].begin().key();
            itemServerId = std::stoll(k);
        }
    }
    CHECK(charServerId > 0);
    CHECK(itemServerId > 0);

    // Character_SetFavorites (2008): mark the seeded character as favorite.
    {
        json body;
        body["ActivateByServerIds"] = json::object({{std::to_string(charServerId), true}});
        Reply r = api(http, &s, 2008, body);
        CHECK(VERIFY_REPLY(r, 2008));
        if (r.parsed) {
            CHECK(r.inner.contains("CharacterDBs") && r.inner["CharacterDBs"].is_array() && r.inner["CharacterDBs"].size() == 1);
            if (r.inner.contains("CharacterDBs") && r.inner["CharacterDBs"].is_array() && !r.inner["CharacterDBs"].empty()) {
                EXPECT_INT(r.inner["CharacterDBs"][0], "ServerId", charServerId);
                EXPECT_BOOL(r.inner["CharacterDBs"][0], "IsFavorite", true);
            }
        }
    }

    // Item_Lock (4003): echo the item back.
    {
        Reply r = api(http, &s, 4003, json{{"TargetServerId", itemServerId}, {"IsLocked", true}});
        CHECK(VERIFY_REPLY(r, 4003));
        if (r.parsed) {
            CHECK(r.inner.contains("ItemDB") && r.inner["ItemDB"].is_object());
            if (r.inner.contains("ItemDB") && r.inner["ItemDB"].is_object()) {
                EXPECT_INT(r.inner["ItemDB"], "ServerId", itemServerId);
            }
        }
    }

    // Item_Sell (4001): discard the item, return the (unchanged) currency.
    {
        Reply r = api(http, &s, 4001, json{{"TargetServerIds", json::array({itemServerId})}});
        CHECK(VERIFY_REPLY(r, 4001));
        if (r.parsed) {
            CHECK(r.inner.contains("AccountCurrencyDB") && r.inner["AccountCurrencyDB"].is_object());
        }
        Reply list = api(http, &s, 4000);
        CHECK(VERIFY_REPLY(list, 4000));
        if (list.parsed) {
            bool gone = true;
            if (list.inner.contains("ItemDBs") && list.inner["ItemDBs"].is_array()) {
                for (const auto& it : list.inner["ItemDBs"]) {
                    if (it.value("ServerId", 0LL) == itemServerId) gone = false;
                }
            }
            CHECK(gone);
        }
    }

    // MemoryLobby_SetMain + UpdateLobbyMode + Interact.
    {
        adminPostJson(http, base + "/items", json{{"uniqueId", 9002}, {"amount", 1}, {"parcelType", "MemoryLobby"}});
        Reply setMain = api(http, &s, 12001, json{{"MemoryLobbyId", 9002}});
        CHECK(VERIFY_REPLY(setMain, 12001));
        if (setMain.parsed) {
            CHECK(setMain.inner.contains("AccountDB") && setMain.inner["AccountDB"].is_object());
            if (setMain.inner.contains("AccountDB") && setMain.inner["AccountDB"].is_object()) {
                EXPECT_INT(setMain.inner["AccountDB"], "MemoryLobbyUniqueId", 9002);
            }
        }
        Reply lobbyMode = api(http, &s, 12002, json{{"IsMemoryLobbyMode", true}});
        CHECK(VERIFY_REPLY(lobbyMode, 12002));
        Reply interact = api(http, &s, 12003);
        CHECK(VERIFY_REPLY(interact, 12003));
        // The lobby-mode flag persists into the account view.
        Reply auth = api(http, &s, 1002);
        if (VERIFY_REPLY(auth, 1002) && auth.parsed && auth.inner.contains("AccountDB") && auth.inner["AccountDB"].is_object()) {
            EXPECT_INT(auth.inner["AccountDB"], "LobbyMode", 1);
            EXPECT_INT(auth.inner["AccountDB"], "MemoryLobbyUniqueId", 9002);
        }
    }
}

// ---------------------------------------------------------------------------
// Integration: queuing & handshake
// ---------------------------------------------------------------------------

void testQueuingAndHandshake(httplib::Client& http, App& app) {
    Bytes aesKey = randomBytes(32);
    Bytes aesIv = randomBytes(16);
    {
        json req{{"Protocol", 50001}, {"ClientGeneratedKey", base64Encode(aesKey)}, {"ClientGeneratedIV", base64Encode(aesIv)}};
        Reply r = sendRequest(http, req);
        CHECK(VERIFY_REPLY(r, 50001));
        if (r.parsed) {
            for (const char* k : {"EncryptedKey", "SignedKey", "EncryptedIV", "SignedIV", "EncryptedSqlCipherKey", "EncryptedSqlCipherLicense"}) {
                ++gChecks;
                if (!r.inner.contains(k) || !r.inner[k].is_string() || r.inner[k].get<std::string>().empty()) {
                    reportFail(std::string("missing/empty field ") + k, __FILE__, __LINE__);
                }
            }
            CHECK(!r.inner.contains("ServerTimeTicks"));
            CHECK(!r.inner.contains("SessionKey"));
            auto decryptField = [&](const char* field) -> std::optional<Bytes> {
                if (!r.inner.contains(field) || !r.inner[field].is_string()) return std::nullopt;
                auto bin = base64Decode(r.inner[field].get<std::string>());
                if (!bin) return std::nullopt;
                return aesCbcDecrypt(*bin, aesKey, aesIv);
            };
            auto keyPlain = decryptField("EncryptedKey");
            CHECK(keyPlain.has_value());
            if (keyPlain) {
                auto serverKey = base64Decode(bytesToString(*keyPlain));
                CHECK(serverKey.has_value() && serverKey->size() == 16);
            }
            auto ivPlain = decryptField("EncryptedIV");
            CHECK(ivPlain.has_value());
            if (ivPlain) {
                auto serverIv = base64Decode(bytesToString(*ivPlain));
                CHECK(serverIv.has_value() && serverIv->size() == 16);
            }
            auto verifyField = [&](const char* encField, const char* sigField) -> bool {
                if (!r.inner.contains(encField) || !r.inner.contains(sigField)) return false;
                if (!r.inner[encField].is_string() || !r.inner[sigField].is_string()) return false;
                auto enc = base64Decode(r.inner[encField].get<std::string>());
                auto sig = base64Decode(r.inner[sigField].get<std::string>());
                if (!enc || !sig) return false;
                return verifyRsaSha1Pkcs1(app.rsaKey().publicPem(), *enc, *sig);
            };
            CHECK(verifyField("EncryptedKey", "SignedKey"));
            CHECK(verifyField("EncryptedIV", "SignedIV"));
            auto sqlKeyPlain = decryptField("EncryptedSqlCipherKey");
            CHECK(sqlKeyPlain.has_value());
            if (sqlKeyPlain) {
                auto keyBytes = base64Decode(bytesToString(*sqlKeyPlain));
                auto expected = hexDecode("00112233445566778899aabbccddeeff");
                CHECK(keyBytes.has_value() && expected.has_value());
                if (keyBytes && expected) CHECK(*keyBytes == *expected);
            }
            auto sqlLicPlain = decryptField("EncryptedSqlCipherLicense");
            CHECK(sqlLicPlain.has_value());
            if (sqlLicPlain) CHECK_EQ(bytesToString(*sqlLicPlain), std::string("SQLCIPHER-LICENSE"));
        }
        CHECK(!app.aesStore().candidates().empty());
        CHECK(std::filesystem::exists(app.config().aesSessionsPath));
    }
    {
        Reply r = sendRequest(http, json{{"Protocol", 1}}, &aesKey, &aesIv);
        CHECK_EQ(r.httpStatus, 200);
        CHECK(!r.rawBody.empty() && r.rawBody[0] != '{');
        CHECK(VERIFY_REPLY(r, 1));
        if (r.parsed) {
            EXPECT_INT(r.inner, "CurrentVersion", app.config().authCurrentVersion);
        }
    }
    {
        Reply r = sendRequest(http, json{{"Protocol", 50001}});
        CHECK(VERIFY_ERROR(r, 500));
    }
    {
        Reply r = sendRequest(http, json{{"Protocol", 50000}, {"NpSN", 1234567890123LL}, {"NpToken", "tok"}, {"Npacode", "nacode"}, {"WaitingTicket", "W-1"}});
        CHECK(VERIFY_REPLY(r, 50000));
        if (r.parsed) {
            EXPECT_STR(r.inner, "WaitingTicket", "W-1");
            auto enter = base64Decode(r.inner.value("EnterTicket", ""));
            CHECK(enter.has_value());
            if (enter) CHECK_EQ(bytesToString(*enter), std::string("1234567890123/tok"));
            int64_t seq = 0;
            int64_t allowed = 0;
            if (r.inner.contains("TicketSequence")) parseInt64(r.inner["TicketSequence"], seq);
            if (r.inner.contains("AllowedSequence")) parseInt64(r.inner["AllowedSequence"], allowed);
            CHECK(seq >= 130000000LL);
            CHECK_EQ(allowed, seq + 1722);
            CHECK(r.inner.contains("RequiredSecondsPerUser"));
            if (r.inner.contains("RequiredSecondsPerUser")) {
                CHECK(r.inner["RequiredSecondsPerUser"].get<double>() > 0.0);
            }
            EXPECT_STR(r.inner, "Birth", "");
            EXPECT_STR(r.inner, "ServerSeed", "");
            CHECK(!r.inner.contains("ServerTimeTicks"));
        }
    }
    {
        Reply r = sendRequest(http, json{{"Protocol", 50000}, {"NpSN", 42}, {"NpToken", "plain"}, {"WaitingTicket", ""}});
        CHECK(VERIFY_REPLY(r, 50000));
        if (r.parsed) {
            CHECK(!r.inner.contains("WaitingTicket"));
            auto enter = base64Decode(r.inner.value("EnterTicket", ""));
            CHECK(enter.has_value());
            if (enter) CHECK_EQ(bytesToString(*enter), std::string("42/plain"));
        }
    }
    {
        Reply gl = sendRequest(http, json{{"Protocol", 50001}, {"NpSN", 42}, {"NpToken", "gltok"}});
        ++gChecks;
        if (!gl.parsed) {
            reportFail("GL alias reply did not parse: " + gl.parseError, __FILE__, __LINE__);
        } else {
            CHECK_EQ(gl.outerProtocol, std::string("Queuing_GetTicketGL"));
            CHECK_EQ(gl.inner.value("Protocol", 0), 50001);
            auto enter = base64Decode(gl.inner.value("EnterTicket", ""));
            CHECK(enter.has_value());
            if (enter) CHECK_EQ(bytesToString(*enter), std::string("42/gltok"));
            CHECK(gl.inner.contains("TicketSequence"));
            CHECK(!gl.inner.contains("ServerTimeTicks"));
        }
    }
    {
        Bytes k2 = randomBytes(16);
        Bytes iv2 = randomBytes(16);
        json req{{"Protocol", 50002}, {"YostarUID", 777}, {"YostarToken", "ytok"},
                 {"ClientGeneratedKey", base64Encode(k2)}, {"ClientGeneratedIV", base64Encode(iv2)}};
        Reply a = sendRequest(http, req);
        CHECK(VERIFY_REPLY(a, 50002));
        if (a.parsed) {
            CHECK(!a.inner.contains("ServerTimeTicks"));
            auto ticket = base64Decode(a.inner.value("AuthTicket", ""));
            CHECK(ticket.has_value());
            if (ticket) CHECK_EQ(bytesToString(*ticket), std::string("777/ytok"));
            EXPECT_STR(a.inner, "Birth", "");
            CHECK(a.inner.contains("EncryptedKey") && a.inner.contains("EncryptedSqlCipherKey"));
            auto bin = base64Decode(a.inner.value("EncryptedKey", ""));
            auto dec = bin ? aesCbcDecrypt(*bin, k2, iv2) : std::nullopt;
            CHECK(dec.has_value());
        }
    }
    {
        Reply w1 = sendRequest(http, json{{"Protocol", 50003}, {"WaitingTicket", "WQ-9"}, {"NpSN", 55}, {"NpToken", "wq-token"}, {"AuthTicket", ""}});
        CHECK(VERIFY_REPLY(w1, 50003));
        if (w1.parsed) {
            EXPECT_STR(w1.inner, "WaitingTicket", "WQ-9");
            auto e = base64Decode(w1.inner.value("EnterTicket", ""));
            CHECK(e.has_value());
            if (e) CHECK_EQ(bytesToString(*e), std::string("55/wq-token"));
            EXPECT_STR(w1.inner, "ServerSeed", "");
            CHECK(!w1.inner.contains("ServerTimeTicks"));
        }
        Reply w2 = sendRequest(http, json{{"Protocol", 50003}, {"WaitingTicket", "WQ-9"}, {"AuthTicket", "AUTH-T"}});
        CHECK(VERIFY_REPLY(w2, 50003));
        if (w2.parsed) {
            EXPECT_STR(w2.inner, "WaitingTicket", "WQ-9");
            EXPECT_STR(w2.inner, "EnterTicket", "AUTH-T");
        }
    }
    {
        Bytes k3 = randomBytes(16);
        Bytes iv3 = randomBytes(16);
        Reply pc = sendRequest(http, json{{"Protocol", 1007}, {"ClientGeneratedKey", base64Encode(k3)}, {"ClientGeneratedIV", base64Encode(iv3)}});
        CHECK(VERIFY_REPLY(pc, 1007));
        if (pc.parsed) {
            CHECK(pc.inner.contains("ServerTimeTicks"));
            CHECK(!pc.inner.contains("SessionKey"));
            CHECK(!pc.inner.contains("AccountId"));
            auto bin = base64Decode(pc.inner.value("EncryptedKey", ""));
            auto dec = bin ? aesCbcDecrypt(*bin, k3, iv3) : std::nullopt;
            CHECK(dec.has_value());
            auto sig = base64Decode(pc.inner.value("SignedKey", ""));
            CHECK(sig.has_value());
            if (bin && sig) CHECK(verifyRsaSha1Pkcs1(app.rsaKey().publicPem(), *bin, *sig));
        }
        Reply badPc = sendRequest(http, json{{"Protocol", 1007}});
        CHECK(VERIFY_ERROR(badPc, 500));
    }
    // Account_CheckNexon raw client material
    int64_t nexoAccountId = 0;
    std::string nexoToken;
    {
        Bytes ck = randomBytes(16);
        Bytes cvi = randomBytes(16);
        Reply cn = sendRequest(http, makeCheckNexonFields(900101, "tok-a", ck, cvi));
        CHECK(VERIFY_REPLY(cn, 1014));
        if (cn.parsed) {
            EXPECT_INT(cn.inner, "ResultState", 1);
            CHECK(cn.inner.contains("AccountId"));
            CHECK(cn.inner.contains("SessionKey") && cn.inner["SessionKey"].is_object());
            nexoAccountId = cn.inner.value("AccountId", 0LL);
            if (cn.inner.contains("SessionKey") && cn.inner["SessionKey"].is_object()) {
                nexoToken = cn.inner["SessionKey"].value("MxToken", "");
            }
            CHECK(nexoAccountId > 0);
            CHECK_EQ(nexoToken.size(), (size_t)36);
            auto bin = base64Decode(cn.inner.value("EncryptedKey", ""));
            auto dec = bin ? aesCbcDecrypt(*bin, ck, cvi) : std::nullopt;
            CHECK(dec.has_value());
            auto stored = app.storage().accountById(nexoAccountId);
            CHECK(stored.has_value());
            if (stored) CHECK_EQ(stored->publisherAccountId, 900101LL);
        }
    }
    // same publisher with new ticket token -> same account, rotated session
    {
        Bytes ck = randomBytes(16);
        Bytes cvi = randomBytes(16);
        Reply cn2 = sendRequest(http, makeCheckNexonFields(900101, "tok-b", ck, cvi));
        CHECK(VERIFY_REPLY(cn2, 1014));
        if (cn2.parsed) {
            EXPECT_INT(cn2.inner, "AccountId", nexoAccountId);
            std::string tok2 = cn2.inner.contains("SessionKey") && cn2.inner["SessionKey"].is_object()
                                   ? cn2.inner["SessionKey"].value("MxToken", "")
                                   : std::string();
            CHECK(!tok2.empty() && tok2 != nexoToken);
            Session old{nexoAccountId, nexoToken};
            Reply invalid = api(http, &old, 1003);
            CHECK(VERIFY_ERROR(invalid, 3));
            Session fresh{nexoAccountId, tok2};
            Reply ok = api(http, &fresh, 1003);
            CHECK(VERIFY_REPLY(ok, 1003));
        }
    }
    // invalid tickets
    {
        Bytes ck = randomBytes(16);
        Bytes cvi = randomBytes(16);
        std::string noSlash = "no-slash-here";
        Reply r = sendRequest(http, json{{"Protocol", 1014}, {"EnterTicket", base64Encode(std::string_view(noSlash))},
                                         {"ClientGeneratedKey", base64Encode(ck)}, {"ClientGeneratedIV", base64Encode(cvi)}});
        CHECK(VERIFY_ERROR(r, 1020));
        Reply r2 = sendRequest(http, json{{"Protocol", 1014}, {"EnterTicket", "!!!"},
                                          {"ClientGeneratedKey", base64Encode(ck)}, {"ClientGeneratedIV", base64Encode(cvi)}});
        CHECK(VERIFY_ERROR(r2, 1020));
        Reply r3 = sendRequest(http, json{{"Protocol", 1014}, {"EnterTicket", base64Encode(std::string_view(std::string("/onlytoken")))},
                                          {"ClientGeneratedKey", base64Encode(ck)}, {"ClientGeneratedIV", base64Encode(cvi)}});
        CHECK(VERIFY_ERROR(r3, 1020));
    }
    // Account_CheckNexon with RSA-encrypted client material, then AES request using those keys
    {
        Bytes rkey = randomBytes(16);
        Bytes riv = randomBytes(16);
        auto ek = app.rsaKey().encryptWithPublic(rkey, RsaPadding::OaepSha256);
        auto ei = app.rsaKey().encryptWithPublic(riv, RsaPadding::OaepSha256);
        CHECK(ek.has_value() && ei.has_value());
        if (ek && ei) {
            std::string ticket = "900102/rsa-ticket";
            json f{{"Protocol", 1014}, {"EnterTicket", base64Encode(std::string_view(ticket))},
                   {"ClientGeneratedKey", base64Encode(*ek)}, {"ClientGeneratedIV", base64Encode(*ei)}};
            Reply rr = sendRequest(http, f);
            CHECK(VERIFY_REPLY(rr, 1014));
            if (rr.parsed) {
                auto kb = base64Decode(rr.inner.value("EncryptedKey", ""));
                auto kd = kb ? aesCbcDecrypt(*kb, rkey, riv) : std::nullopt;
                CHECK(kd.has_value());
            }
            Reply er = sendRequest(http, json{{"Protocol", 1}}, &rkey, &riv);
            CHECK(VERIFY_REPLY(er, 1));
        }
    }
    // Account_CheckYostar
    {
        Bytes yk = randomBytes(16);
        Bytes yiv = randomBytes(16);
        std::string yticket = "900201/yticket";
        json req{{"Protocol", 1009}, {"UID", 900201}, {"EnterTicket", base64Encode(std::string_view(yticket))},
                 {"ClientGeneratedKey", base64Encode(yk)}, {"ClientGeneratedIV", base64Encode(yiv)}};
        Reply y = sendRequest(http, req);
        CHECK(VERIFY_REPLY(y, 1009));
        if (y.parsed) {
            EXPECT_INT(y.inner, "ResultState", 1);
            CHECK(y.inner.contains("ResultMessag"));
            CHECK(y.inner.value("AccountId", 0LL) > 0);
        }
        Reply yBad = sendRequest(http, json{{"Protocol", 1009}, {"UID", 0},
                                            {"ClientGeneratedKey", base64Encode(yk)}, {"ClientGeneratedIV", base64Encode(yiv)}});
        // missing publisher id -> EnterTicket empty -> invalid ticket
        CHECK(VERIFY_ERROR(yBad, 1020));
    }
}

// ---------------------------------------------------------------------------
// Integration: account lifecycle
// ---------------------------------------------------------------------------

void testAccountLifecycle(httplib::Client& http, App& app) {
    Session s = createSession(http, 800001, "life-token");
    if (s.accountId == 0) return;

    // Account_Auth
    {
        Reply a = api(http, &s, 1002);
        CHECK(VERIFY_REPLY(a, 1002));
        if (a.parsed) {
            EXPECT_INT(a.inner, "CurrentVersion", app.config().authCurrentVersion);
            EXPECT_STR(a.inner, "TTSCdnUri", "https://ba.dn.nexoncdn.co.kr/tts/version2/");
            CHECK(a.inner.contains("AccountDB") && a.inner["AccountDB"].is_object());
            if (a.inner.contains("AccountDB") && a.inner["AccountDB"].is_object()) {
                const json& acc = a.inner["AccountDB"];
                EXPECT_INT(acc, "ServerId", s.accountId);
                EXPECT_INT(acc, "Level", 1);
                EXPECT_INT(acc, "State", 1);
                EXPECT_INT(acc, "RetentionDays", 0);
                CHECK(!acc.contains("Nickname"));
                CHECK(!acc.contains("RepresentCharacterServerId"));
                CHECK(acc.contains("CreateDate") && acc["CreateDate"].is_string());
            }
            EXPECT_EMPTY_OBJ(a.inner, "OptionDB");
            CHECK(a.inner.contains("EncryptedUID") && a.inner["EncryptedUID"].is_string());
            if (a.inner.contains("EncryptedUID") && a.inner["EncryptedUID"].is_string()) {
                std::string uid = a.inner["EncryptedUID"].get<std::string>();
                CHECK_EQ(uid.size(), (size_t)26);
                bool alphaOk = true;
                for (char c : uid) {
                    if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) alphaOk = false;
                }
                CHECK(alphaOk);
            }
            EXPECT_EMPTY_OBJ(a.inner, "AccountRestrictionsDB");
            for (const char* k : {"AttendanceBookRewards", "AttendanceHistoryDBs", "RepurchasableMonthlyProductCountDBs",
                                  "MonthlyProductParcel", "MonthlyProductMail", "BiweeklyProductParcel", "BiweeklyProductMail",
                                  "WeeklyProductParcel", "WeeklyProductMail", "IssueAlertInfos", "StreakRecordDBs",
                                  "SeasonRecordDBs", "AccountLimitedFlashSaleDBs", "NewlyAddedShopCashIds"}) {
                EXPECT_EMPTY_ARR(a.inner, k);
            }
            CHECK(a.inner.contains("SessionKey") && a.inner["SessionKey"].is_object());
            if (a.inner.contains("SessionKey") && a.inner["SessionKey"].is_object()) {
                EXPECT_INT(a.inner["SessionKey"], "AccountServerId", s.accountId);
                EXPECT_STR(a.inner["SessionKey"], "MxToken", s.token);
            }
            EXPECT_INT(a.inner, "AccountId", s.accountId);
            CHECK(a.inner.contains("StaticOpenConditions") && a.inner["StaticOpenConditions"].is_object());
            if (a.inner.contains("StaticOpenConditions") && a.inner["StaticOpenConditions"].is_object()) {
                const json& soc = a.inner["StaticOpenConditions"];
                CHECK_EQ(soc.size(), staticOpenConditionKeys().size());
                EXPECT_INT(soc, "Shop", 0);
                EXPECT_INT(soc, "Main_L_1_5", 0);
                bool allZero = true;
                for (auto it = soc.begin(); it != soc.end(); ++it) {
                    int64_t v = 1;
                    if (parseInt64(it.value(), v) && v != 0) allZero = false;
                }
                CHECK(allZero);
            }
            CHECK(a.inner.contains("ServerTimeTicks"));
            CHECK(!a.inner.contains("ServerNotification"));
        }
        // Account_Auth2 mirrors Account_Auth
        Reply a2 = api(http, &s, 1012);
        CHECK(VERIFY_REPLY(a2, 1012));
        if (a2.parsed) {
            CHECK(a2.inner.contains("StaticOpenConditions") && a2.inner["StaticOpenConditions"].size() == staticOpenConditionKeys().size());
            EXPECT_INT(a2.inner["AccountDB"], "ServerId", s.accountId);
            CHECK(a2.inner.contains("SessionKey") && a2.inner["SessionKey"].value("MxToken", "") == s.token);
        }
    }

    // Nickname rules
    {
        Reply n1 = api(http, &s, 1001, json{{"Nickname", "Sensei"}});
        CHECK(VERIFY_REPLY(n1, 1001));
        if (n1.parsed) {
            EXPECT_STR(n1.inner["AccountDB"], "Nickname", "Sensei");
            EXPECT_STR(n1.inner["AccountDB"], "CallName", "Sensei");
            CHECK(n1.inner["AccountDB"].contains("CallNameUpdateTime"));
        }
        Reply nEmpty = api(http, &s, 1001, json{{"Nickname", "   "}});
        CHECK(VERIFY_ERROR(nEmpty, 1005));
        Reply nLong = api(http, &s, 1001, json{{"Nickname", std::string(21, 'a')}});
        CHECK(VERIFY_ERROR(nLong, 1008));
        Reply nMax = api(http, &s, 1001, json{{"Nickname", std::string(20, 'b')}});
        CHECK(VERIFY_REPLY(nMax, 1001));
        Reply nMissing = api(http, &s, 1001, json::object());
        CHECK(VERIFY_ERROR(nMissing, 1005));
    }

    // CallName
    {
        Reply c1 = api(http, &s, 1010, json{{"CallName", "Shiroko"}, {"CallNameKatakana", "シロコ"}, {"CallNameKorean", "시로코"}});
        CHECK(VERIFY_REPLY(c1, 1010));
        if (c1.parsed) {
            EXPECT_STR(c1.inner["AccountDB"], "CallName", "Shiroko");
            EXPECT_STR(c1.inner["AccountDB"], "CallNameKatakana", "シロコ");
            EXPECT_STR(c1.inner["AccountDB"], "CallNameKorean", "시로코");
            CHECK(c1.inner["AccountDB"].contains("CallNameUpdateTime"));
        }
        Reply c2 = api(http, &s, 1010, json{{"CallNameKorean", "아로나"}});
        CHECK(VERIFY_REPLY(c2, 1010));
        if (c2.parsed) {
            EXPECT_STR(c2.inner["AccountDB"], "CallName", "Shiroko");
            EXPECT_STR(c2.inner["AccountDB"], "CallNameKorean", "아로나");
        }
    }

    // BirthDay
    {
        Reply b = api(http, &s, 1011, json{{"BirthDay", "2000-05-06T00:00:00"}});
        CHECK(VERIFY_REPLY(b, 1011));
        if (b.parsed) {
            EXPECT_STR(b.inner["AccountDB"], "BirthDay", "2000-05-06T00:00:00");
        }
    }

    // CurrencySync baseline
    {
        Reply cs = api(http, &s, 1003);
        CHECK(VERIFY_REPLY(cs, 1003));
        if (cs.parsed) {
            EXPECT_EMPTY_OBJ(cs.inner, "ExpiredCurrency");
            CHECK(cs.inner.contains("AccountCurrencyDB") && cs.inner["AccountCurrencyDB"].is_object());
            if (cs.inner.contains("AccountCurrencyDB") && cs.inner["AccountCurrencyDB"].is_object()) {
                const json& db = cs.inner["AccountCurrencyDB"];
                EXPECT_INT(db, "AccountLevel", 1);
                EXPECT_INT(db, "AcademyLocationRankSum", 1);
                CHECK(db.contains("CurrencyDict") && db["CurrencyDict"].is_object());
                if (db.contains("CurrencyDict") && db["CurrencyDict"].is_object()) {
                    const json& cd = db["CurrencyDict"];
                    CHECK_EQ(cd.size(), officialCurrencies().size());
                    for (const auto& cur : officialCurrencies()) {
                        EXPECT_INT(cd, cur.name, 0);
                    }
                }
                CHECK(db.contains("UpdateTimeDict") && db["UpdateTimeDict"].is_object());
                if (db.contains("UpdateTimeDict") && db["UpdateTimeDict"].is_object()) {
                    const json& ud = db["UpdateTimeDict"];
                    CHECK_EQ(ud.size(), currencyUpdateTimeKeys().size());
                    CHECK(!ud.contains("Gold") && !ud.contains("GemPaid") && !ud.contains("GemBonus") && !ud.contains("Gem"));
                    CHECK(ud.contains("ActionPoint"));
                    if (ud.contains("ActionPoint") && ud["ActionPoint"].is_string()) {
                        CHECK_EQ(ud["ActionPoint"].get<std::string>().size(), (size_t)19);
                    }
                }
            }
            CHECK(!cs.inner.contains("ServerNotification"));
        }
    }

    // SetRepresentCharacterAndComment without a character yet
    {
        Reply rc = api(http, &s, 1004, json{{"RepresentCharacterServerId", 0}, {"Comment", "Hello"}});
        CHECK(VERIFY_REPLY(rc, 1004));
        if (rc.parsed) {
            EXPECT_STR(rc.inner["AccountDB"], "Comment", "Hello");
            CHECK(!rc.inner.contains("RepresentCharacterDB"));
        }
    }

    // Tutorial
    {
        Reply gt = api(http, &s, 1005);
        CHECK(VERIFY_REPLY(gt, 1005));
        if (gt.parsed) {
            CHECK(!gt.inner.contains("ServerNotification"));
            CHECK(gt.inner.contains("TutorialIds") && gt.inner["TutorialIds"].is_array());
            if (gt.inner.contains("TutorialIds") && gt.inner["TutorialIds"].is_array()) {
                std::vector<int> ids = gt.inner["TutorialIds"].get<std::vector<int>>();
                CHECK_EQ(ids.size(), (size_t)27);
                for (size_t i = 0; i < ids.size(); ++i) CHECK_EQ(ids[i], static_cast<int>(i + 1));
            }
        }
        Reply st = api(http, &s, 1006, json{{"TutorialIds", {1, 2, 3, 4}}});
        CHECK(VERIFY_REPLY(st, 1006));
        Reply gt2 = api(http, &s, 1005);
        CHECK(VERIFY_REPLY(gt2, 1005));
        if (gt2.parsed) {
            std::vector<int> ids = gt2.inner.value("TutorialIds", std::vector<int>{});
            CHECK_EQ(ids.size(), (size_t)4);
            for (size_t i = 0; i < ids.size() && i < 4; ++i) CHECK_EQ(ids[i], static_cast<int>(i + 1));
        }
    }

    // Account_LoginSync shape
    {
        Reply ls = api(http, &s, 1019);
        CHECK(VERIFY_REPLY(ls, 1019));
        if (ls.parsed) {
            CHECK(ls.inner.contains("FriendCode") && ls.inner["FriendCode"].is_string());
            if (ls.inner.contains("FriendCode") && ls.inner["FriendCode"].is_string()) {
                std::string fc = ls.inner["FriendCode"].get<std::string>();
                CHECK_EQ(fc.size(), (size_t)8);
                bool upper = true;
                for (char c : fc) if (c < 'A' || c > 'Z') upper = false;
                CHECK(upper);
            }
            CHECK(ls.inner.contains("StaticOpenConditions") && ls.inner["StaticOpenConditions"].size() == staticOpenConditionKeys().size());
            EXPECT_EMPTY_ARR(ls.inner, "PickupFirstGetHistoryDBs");
            EXPECT_EMPTY_ARR(ls.inner, "AccountLevelRewardIds");
            EXPECT_EMPTY_ARR(ls.inner, "SNSPostDBs");
            CHECK(!ls.inner.contains("ItemListResponse"));
            CHECK(!ls.inner.contains("ServerNotification"));

            const std::vector<std::pair<const char*, int>> children = {
                {"CafeGetInfoResponse", 20000}, {"AccountCurrencySyncResponse", 1003}, {"CharacterListResponse", 2000},
                {"EquipmentItemListResponse", 3000}, {"CharacterGearListResponse", 44000}, {"EchelonListResponse", 5000},
                {"MemoryLobbyListResponse", 12000}, {"CampaignListResponse", 6000}, {"ArenaLoginResponse", 22001},
                {"RaidLoginResponse", 17018}, {"EliminateRaidLoginResponse", 45000}, {"CraftInfoListResponse", 21000},
                {"ClanLoginResponse", 28001}, {"MomotalkOutlineResponse", 33000}, {"ScenarioListResponse", 19000},
                {"ShopGachaRecruitListResponse", 10006}, {"TimeAttackDungeonLoginResponse", 39006},
                {"EventContentPermanentListResponse", 30041}, {"AttachmentGetResponse", 46000},
                {"BillingPurchaseListByNexonResponse", 29005}, {"AttachmentEmblemListResponse", 46001},
                {"AttachmentStudentFrameListResponse", 46004}, {"ContentSweepMultiSweepPresetListResponse", 27002},
                {"StickerListResponse", 47000}, {"MultiFloorRaidSyncResponse", 49000}, {"MultiFloorRaidLoginResponse", 49004},
            };
            for (const auto& [key, proto] : children) {
                if (const json* c = REQUIRE_CHILD(ls.inner, key)) {
                    const json& cc = *c;
                    EXPECT_INT(cc, "Protocol", proto);
                    CHECK_MSG(!cc.contains("SessionKey"), key);
                    if (proto != 49000) CHECK_MSG(!cc.contains("ServerTimeTicks"), key);
                }
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "CafeGetInfoResponse")) {
                EXPECT_EMPTY_ARR(*c, "CafeDBs");
                EXPECT_EMPTY_ARR(*c, "FurnitureDBs");
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "AccountCurrencySyncResponse")) {
                CHECK(c->contains("AccountCurrencyDB") && (*c)["AccountCurrencyDB"].is_object());
                EXPECT_EMPTY_OBJ(*c, "ExpiredCurrency");
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "CharacterListResponse")) {
                EXPECT_EMPTY_ARR(*c, "CharacterDBs");
                EXPECT_EMPTY_ARR(*c, "TSSCharacterDBs");
                EXPECT_EMPTY_ARR(*c, "WeaponDBs");
                EXPECT_EMPTY_ARR(*c, "CostumeDBs");
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "EquipmentItemListResponse")) EXPECT_EMPTY_ARR(*c, "EquipmentDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "CharacterGearListResponse")) EXPECT_EMPTY_ARR(*c, "GearDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "EchelonListResponse")) EXPECT_EMPTY_ARR(*c, "EchelonDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "MemoryLobbyListResponse")) {
                EXPECT_EMPTY_ARR(*c, "MemoryLobbyDBs");
                EXPECT_EMPTY_ARR(*c, "MemoryLobbyIds");
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "CampaignListResponse")) {
                EXPECT_EMPTY_ARR(*c, "CampaignChapterClearRewardHistoryDBs");
                EXPECT_EMPTY_ARR(*c, "StageHistoryDBs");
                EXPECT_EMPTY_ARR(*c, "StrategyObjecthistoryDBs");
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "ArenaLoginResponse")) {
                if (c->contains("ArenaPlayerInfoDB") && (*c)["ArenaPlayerInfoDB"].is_object()) {
                    const json& ai = (*c)["ArenaPlayerInfoDB"];
                    EXPECT_INT(ai, "CurrentSeasonId", 1);
                    EXPECT_INT(ai, "PlayerGroupId", 1);
                    EXPECT_INT(ai, "CurrentRank", 1);
                    for (const char* k : {"TimeRewardLastUpdateTime", "BattleEnterActiveTime", "DailyRewardActiveTime"}) {
                        CHECK_MSG(ai.contains(k) && ai[k].is_string() && ai[k].get<std::string>().size() == 19, k);
                    }
                } else {
                    reportFail("ArenaPlayerInfoDB missing", __FILE__, __LINE__);
                }
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "RaidLoginResponse")) EXPECT_INT(*c, "SeasonType", 1);
            if (const json* c = REQUIRE_CHILD(ls.inner, "EliminateRaidLoginResponse")) EXPECT_INT(*c, "SeasonType", 1);
            if (const json* c = REQUIRE_CHILD(ls.inner, "ClanLoginResponse")) {
                if (c->contains("AccountClanMemberDB") && (*c)["AccountClanMemberDB"].is_object()) {
                    EXPECT_INT((*c)["AccountClanMemberDB"], "AccountId", s.accountId);
                } else {
                    reportFail("AccountClanMemberDB missing", __FILE__, __LINE__);
                }
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "MomotalkOutlineResponse")) {
                EXPECT_EMPTY_ARR(*c, "MomoTalkOutLineDBs");
                EXPECT_EMPTY_OBJ(*c, "FavorScheduleRecords");
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "ScenarioListResponse")) {
                EXPECT_EMPTY_ARR(*c, "ScenarioHistoryDBs");
                EXPECT_EMPTY_ARR(*c, "ScenarioHistoryIds");
                EXPECT_EMPTY_ARR(*c, "ScenarioGroupHistoryDBs");
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "ShopGachaRecruitListResponse")) EXPECT_EMPTY_ARR(*c, "ShopFreeRecruitHistoryDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "EventContentPermanentListResponse")) EXPECT_EMPTY_ARR(*c, "PermanentDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "AttachmentGetResponse")) {
                if (c->contains("AccountAttachmentDB") && (*c)["AccountAttachmentDB"].is_object()) {
                    EXPECT_INT((*c)["AccountAttachmentDB"], "AccountId", s.accountId);
                } else {
                    reportFail("AccountAttachmentDB missing", __FILE__, __LINE__);
                }
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "BillingPurchaseListByNexonResponse")) {
                for (const char* k : {"CountList", "OrderList", "MonthlyProductList", "ProductMonthlyIdInMailList", "GachaTicketItemIdList",
                                      "BlockedProductDBs", "BattlePassProductList", "BattlePassIdInMailList", "DailyRecordIdInMailList"}) {
                    EXPECT_EMPTY_ARR(*c, k);
                }
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "AttachmentEmblemListResponse")) EXPECT_EMPTY_ARR(*c, "EmblemDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "AttachmentStudentFrameListResponse")) EXPECT_EMPTY_ARR(*c, "StudentFrameDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "ContentSweepMultiSweepPresetListResponse")) EXPECT_EMPTY_ARR(*c, "MultiSweepPresetDBs");
            if (const json* c = REQUIRE_CHILD(ls.inner, "MultiFloorRaidSyncResponse")) {
                EXPECT_EMPTY_ARR(*c, "MultiFloorRaidDBs");
                CHECK(c->contains("ServerTimeTicks") && (*c)["ServerTimeTicks"].get<int64_t>() > 0);
            }
        }
    }

    // simple account handlers
    {
        Reply d = api(http, &s, 1015);
        CHECK(VERIFY_REPLY(d, 1015));
        if (d.parsed) EXPECT_INT(d.inner, "ResultState", 1);
        for (int proto : {1013, 1016, 1017, 1021}) {
            Reply r = api(http, &s, proto);
            CHECK(VERIFY_REPLY(r, proto));
            if (r.parsed) CHECK_EQ(r.inner.size(), (size_t)2);
        }
        Reply v = api(http, &s, 1020);
        CHECK(VERIFY_REPLY(v, 1020));
        if (v.parsed) EXPECT_BOOL(v.inner, "CheckAdultAgree", true);
        Reply neg = api(http, nullptr, 1013);
        CHECK(VERIFY_ERROR(neg, 3));
    }

    // Level rewards
    {
        Reply chk = api(http, &s, 1024);
        CHECK(VERIFY_REPLY(chk, 1024));
        if (chk.parsed) EXPECT_EMPTY_ARR(chk.inner, "AccountLevelRewardIds");
        Reply rcv = api(http, &s, 1025);
        CHECK(VERIFY_REPLY(rcv, 1025));
        if (rcv.parsed) {
            EXPECT_EMPTY_ARR(rcv.inner, "ReceivedAccountLevelRewardIds");
            CHECK(rcv.inner.contains("ParcelResultDB") && rcv.inner["ParcelResultDB"].is_object());
            if (rcv.inner.contains("ParcelResultDB") && rcv.inner["ParcelResultDB"].is_object()) {
                CHECK(rcv.inner["ParcelResultDB"].contains("AccountCurrencyDB"));
            }
        }
    }

    // ProofToken_RequestQuestion / Submit
    {
        Reply q = api(http, &s, 37000);
        CHECK(VERIFY_REPLY(q, 37000));
        if (q.parsed) {
            int64_t hint = q.inner.value("Hint", 0LL);
            std::string question = q.inner.value("Question", "");
            CHECK((hint & ((1LL << 16) - 1)) == 0);
            CHECK((hint & (1LL << 16)) != 0);
            CHECK(!question.empty());
            CHECK(q.inner.contains("SessionKey") && q.inner["SessionKey"].value("MxToken", "") == s.token);
            EXPECT_INT(q.inner, "AccountId", s.accountId);
            CHECK(!q.inner.contains("ServerNotification"));
            int64_t answer = 0;
            for (int64_t offset = 0; offset < (1LL << 16); ++offset) {
                int64_t cand = hint + offset;
                std::string decimal = std::to_string(cand);
                std::string wide = utf16le(decimal);
                Bytes wb(wide.begin(), wide.end());
                if (base32Encode(md5(wb)) == question) {
                    answer = cand;
                    break;
                }
            }
            CHECK(answer != 0);
            Reply sub = api(http, &s, 37001, json{{"Answer", answer}});
            CHECK(VERIFY_REPLY(sub, 37001));
            if (sub.parsed) {
                CHECK(sub.inner.contains("SessionKey"));
                CHECK(!sub.inner.contains("ServerNotification"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Integration: parcels, admin API and content
// ---------------------------------------------------------------------------

void testParcelsAdminAndContent(httplib::Client& http, App& app) {
    Session s = createSession(http, 800002, "parcel-token");
    if (s.accountId == 0) return;
    const std::string base = "/api/admin/accounts/" + std::to_string(s.accountId);

    // admin status & list
    {
        json st = adminGetJson(http, "/api/admin/status");
        EXPECT_BOOL(st, "ok", true);
        EXPECT_STR(st, "name", "Millennium Server");
        EXPECT_INT(st, "port", app.boundPort());
        EXPECT_STR(st, "gameVersion", app.config().gameVersion);
        EXPECT_INT(st, "authCurrentVersion", app.config().authCurrentVersion);
        CHECK(st.contains("protocols") && st["protocols"].is_array());
        if (st.contains("protocols") && st["protocols"].is_array()) {
            std::vector<int> ps = st["protocols"].get<std::vector<int>>();
            auto has = [&](int v) { return std::find(ps.begin(), ps.end(), v) != ps.end(); };
            CHECK(has(1) && has(1002) && has(1014) && has(7001) && has(50001) && has(53000));
        }
        json list = adminGetJson(http, "/api/admin/accounts");
        EXPECT_BOOL(list, "ok", true);
        bool found = false;
        if (list.contains("accounts") && list["accounts"].is_array()) {
            for (const auto& a : list["accounts"]) {
                if (a.value("serverId", 0LL) == s.accountId) found = true;
            }
        }
        CHECK(found);
    }

    // admin details for a fresh account
    {
        json det = adminGetJson(http, base);
        EXPECT_BOOL(det, "ok", true);
        if (det.contains("account") && det["account"].is_object()) EXPECT_INT(det["account"], "ServerId", s.accountId);
        else reportFail("admin details missing account", __FILE__, __LINE__);
        CHECK(det.contains("currency") && det["currency"].is_object());
        EXPECT_EMPTY_ARR(det, "mails");
        EXPECT_EMPTY_ARR(det, "items");
        EXPECT_EMPTY_ARR(det, "equipment");
        EXPECT_EMPTY_ARR(det, "characters");
        EXPECT_EMPTY_ARR(det, "memoryLobbyIds");
        EXPECT_INT(det, "forcedFlags", 0);
    }

    // admin currency adjustments
    {
        json r = adminPostJson(http, base + "/currency", json{{"currency", {{"GemPaid", 500}, {"GemBonus", 100}, {"Gold", 1000}, {"ActionPoint", 50}}}});
        EXPECT_BOOL(r, "ok", true);
        if (r.contains("accountCurrencyDB") && r["accountCurrencyDB"].is_object()) {
            const json& db = r["accountCurrencyDB"];
            EXPECT_INT(db, "AccountLevel", 1);
            const json& cd = db["CurrencyDict"];
            EXPECT_INT(cd, "GemPaid", 500);
            EXPECT_INT(cd, "GemBonus", 100);
            EXPECT_INT(cd, "Gem", 600);
            EXPECT_INT(cd, "Gold", 1000);
            EXPECT_INT(cd, "ActionPoint", 50);
        } else {
            reportFail("admin currency missing accountCurrencyDB", __FILE__, __LINE__);
        }
        json r2 = adminPostJson(http, base + "/currency", json{{"currencyType", "ActionPoint"}, {"amount", 10}});
        if (r2.contains("accountCurrencyDB") && r2["accountCurrencyDB"].is_object()) {
            EXPECT_INT(r2["accountCurrencyDB"]["CurrencyDict"], "ActionPoint", 60);
        }
        json r3 = adminPostJson(http, base + "/currency", json{{"currencyType", "Gem"}, {"amount", 50}});
        if (r3.contains("accountCurrencyDB") && r3["accountCurrencyDB"].is_object()) {
            EXPECT_INT(r3["accountCurrencyDB"]["CurrencyDict"], "GemPaid", 550);
            EXPECT_INT(r3["accountCurrencyDB"]["CurrencyDict"], "Gem", 650);
        }
        adminPostJson(http, base + "/currency", json{{"currencyType", "NotACurrency"}, {"amount", 1}}, 400);
        adminPostJson(http, base + "/currency", json::object(), 400);

        Reply cs = api(http, &s, 1003);
        CHECK(VERIFY_REPLY(cs, 1003));
        if (cs.parsed && cs.inner.contains("AccountCurrencyDB") && cs.inner["AccountCurrencyDB"].is_object()) {
            const json& cd = cs.inner["AccountCurrencyDB"]["CurrencyDict"];
            EXPECT_INT(cd, "GemPaid", 550);
            EXPECT_INT(cd, "GemBonus", 100);
            EXPECT_INT(cd, "Gem", 650);
            EXPECT_INT(cd, "Gold", 1000);
            EXPECT_INT(cd, "ActionPoint", 60);
        }
    }

    // admin single item settlement
    int64_t charServerId = 0;
    {
        json r = adminPostJson(http, base + "/items", json{{"uniqueId", 30001}, {"amount", 7}});
        EXPECT_BOOL(r, "ok", true);
        if (r.contains("result") && r["result"].is_object()) {
            const json& res = r["result"];
            CHECK(res.contains("AccountCurrencyDB"));
            CHECK(res.contains("ItemDBs") && res["ItemDBs"].is_object() && res["ItemDBs"].size() == 1);
            if (res.contains("ItemDBs") && res["ItemDBs"].is_object() && res["ItemDBs"].size() == 1) {
                const json& it = res["ItemDBs"].begin().value();
                EXPECT_INT(it, "UniqueId", 30001);
                EXPECT_INT(it, "StackCount", 7);
                EXPECT_INT(it, "Type", 4);
            }
            CHECK(res.contains("DisplaySequence") && res["DisplaySequence"].is_array() && res["DisplaySequence"].size() == 1);
            CHECK(res.contains("ParcelForMission") && res["ParcelForMission"].is_array() && res["ParcelForMission"].size() == 1);
            if (res.contains("DisplaySequence") && res["DisplaySequence"].is_array() && res["DisplaySequence"].size() == 1) {
                const json& ds = res["DisplaySequence"][0];
                EXPECT_INT(ds["Key"], "Type", 4);
                EXPECT_INT(ds["Key"], "Id", 30001);
                EXPECT_INT(ds, "Amount", 7);
                EXPECT_INT(ds["Multiplier"], "rawValue", 10000);
                EXPECT_INT(ds["Probability"], "rawValue", 10000);
            }
            CHECK(!res.contains("RemovedItemIds"));
        } else {
            reportFail("admin items missing result", __FILE__, __LINE__);
        }
        json r2 = adminPostJson(http, base + "/items", json{{"uniqueId", 30001}, {"amount", 3}});
        if (r2.contains("result") && r2["result"].is_object() && r2["result"].contains("ItemDBs") && r2["result"]["ItemDBs"].is_object() && r2["result"]["ItemDBs"].size() == 1) {
            EXPECT_INT(r2["result"]["ItemDBs"].begin().value(), "StackCount", 10);
        }
    }

    // admin items array form with currency name + item
    {
        json body;
        body["items"] = json::array({
            json{{"type", "Currency"}, {"id", "Gold"}, {"amount", 250}},
            json{{"type", "Item"}, {"id", 30001}, {"amount", 5}},
        });
        json r = adminPostJson(http, base + "/items", body);
        EXPECT_BOOL(r, "ok", true);
        if (r.contains("result") && r["result"].is_object()) {
            const json& res = r["result"];
            if (res.contains("AccountCurrencyDB") && res["AccountCurrencyDB"].is_object()) {
                EXPECT_INT(res["AccountCurrencyDB"]["CurrencyDict"], "Gold", 1250);
                EXPECT_INT(res["AccountCurrencyDB"]["CurrencyDict"], "Gem", 650);
            }
            CHECK(res.contains("DisplaySequence") && res["DisplaySequence"].is_array() && res["DisplaySequence"].size() == 2);
            CHECK(res.contains("ItemDBs") && res["ItemDBs"].is_object() && res["ItemDBs"].size() == 1);
            if (res.contains("ItemDBs") && res["ItemDBs"].is_object() && res["ItemDBs"].size() == 1) {
                EXPECT_INT(res["ItemDBs"].begin().value(), "StackCount", 15);
            }
        }
    }

    // character / equipment / memory lobby settlement
    {
        json r = adminPostJson(http, base + "/items", json{{"uniqueId", 10001}, {"amount", 1}, {"parcelType", "Character"}});
        EXPECT_BOOL(r, "ok", true);
        if (r.contains("result") && r["result"].is_object()) {
            const json& res = r["result"];
            CHECK(res.contains("CharacterDBs") && res["CharacterDBs"].is_array() && res["CharacterDBs"].size() == 1);
            if (res.contains("CharacterDBs") && res["CharacterDBs"].is_array() && res["CharacterDBs"].size() == 1) {
                const json& ch = res["CharacterDBs"][0];
                charServerId = ch.value("ServerId", 0LL);
                CHECK(charServerId > 0);
                EXPECT_INT(ch, "UniqueId", 10001);
                EXPECT_INT(ch, "StarGrade", 1);
                EXPECT_INT(ch, "Level", 1);
                EXPECT_INT(ch, "Type", 1);
                CHECK(ch.contains("EquipmentServerIds") && ch["EquipmentServerIds"].is_array() && ch["EquipmentServerIds"].size() == 3);
                if (ch.contains("PotentialStats") && ch["PotentialStats"].is_object()) {
                    EXPECT_INT(ch["PotentialStats"], "1", 0);
                    EXPECT_INT(ch["PotentialStats"], "2", 0);
                    EXPECT_INT(ch["PotentialStats"], "3", 0);
                }
                if (ch.contains("EngraveFlagByTreeType") && ch["EngraveFlagByTreeType"].is_object()) {
                    EXPECT_INT(ch["EngraveFlagByTreeType"], "1", 0);
                }
            }
            CHECK(res.contains("CharacterNewUniqueIds") && res["CharacterNewUniqueIds"].is_array() && res["CharacterNewUniqueIds"].size() == 1);
            if (res.contains("CharacterNewUniqueIds") && res["CharacterNewUniqueIds"].is_array() && res["CharacterNewUniqueIds"].size() == 1) {
                CHECK_EQ(res["CharacterNewUniqueIds"][0].get<int64_t>(), 10001LL);
            }
        } else {
            reportFail("character settlement missing result", __FILE__, __LINE__);
        }
        // duplicate character grant does not add a second sheet
        json rDup = adminPostJson(http, base + "/items", json{{"uniqueId", 10001}, {"amount", 1}, {"parcelType", "Character"}});
        if (rDup.contains("result") && rDup["result"].is_object()) {
            CHECK(!rDup["result"].contains("CharacterDBs"));
        }
    }
    {
        json r = adminPostJson(http, base + "/items", json{{"uniqueId", 20002}, {"amount", 2}, {"parcelType", "Equipment"}});
        EXPECT_BOOL(r, "ok", true);
        if (r.contains("result") && r["result"].is_object()) {
            const json& res = r["result"];
            CHECK(res.contains("EquipmentDBs") && res["EquipmentDBs"].is_object() && res["EquipmentDBs"].size() == 1);
            if (res.contains("EquipmentDBs") && res["EquipmentDBs"].is_object() && res["EquipmentDBs"].size() == 1) {
                const json& eq = res["EquipmentDBs"].begin().value();
                EXPECT_INT(eq, "UniqueId", 20002);
                EXPECT_INT(eq, "StackCount", 2);
                EXPECT_INT(eq, "Type", 3);
            }
        }
    }
    {
        json r = adminPostJson(http, base + "/items", json{{"uniqueId", 9001}, {"amount", 1}, {"parcelType", "MemoryLobby"}});
        EXPECT_BOOL(r, "ok", true);
        if (r.contains("result") && r["result"].is_object()) {
            const json& res = r["result"];
            CHECK(res.contains("MemoryLobbyDBs") && res["MemoryLobbyDBs"].is_array() && res["MemoryLobbyDBs"].size() == 1);
            CHECK(res.contains("MemoryLobbyIds") && res["MemoryLobbyIds"].is_array() && res["MemoryLobbyIds"].size() == 1);
            if (res.contains("MemoryLobbyDBs") && res["MemoryLobbyDBs"].is_array() && res["MemoryLobbyDBs"].size() == 1) {
                EXPECT_INT(res["MemoryLobbyDBs"][0], "MemoryLobbyUniqueId", 9001);
                EXPECT_INT(res["MemoryLobbyDBs"][0], "Type", 8);
            }
            if (res.contains("MemoryLobbyIds") && res["MemoryLobbyIds"].is_array() && res["MemoryLobbyIds"].size() == 1) {
                CHECK_EQ(res["MemoryLobbyIds"][0].get<int64_t>(), 9001LL);
            }
        }
    }
    adminPostJson(http, base + "/items", json{{"foo", 1}}, 400);
    adminPostJson(http, base + "/items", json{{"uniqueId", 1}, {"amount", 1}, {"parcelType", "Bogus"}}, 400);
    adminGetJson(http, "/api/admin/accounts/99999999", 404);

    // gateway list handlers reflect the seeded content
    {
        Reply ml = api(http, &s, 12000);
        CHECK(VERIFY_REPLY(ml, 12000));
        if (ml.parsed) {
            CHECK(ml.inner.contains("MemoryLobbyDBs") && ml.inner["MemoryLobbyDBs"].is_array() && ml.inner["MemoryLobbyDBs"].size() == 1);
            if (ml.inner.contains("MemoryLobbyDBs") && ml.inner["MemoryLobbyDBs"].is_array() && ml.inner["MemoryLobbyDBs"].size() == 1) {
                EXPECT_INT(ml.inner["MemoryLobbyDBs"][0], "MemoryLobbyUniqueId", 9001);
            }
            if (ml.inner.contains("MemoryLobbyIds") && ml.inner["MemoryLobbyIds"].is_array() && ml.inner["MemoryLobbyIds"].size() == 1) {
                CHECK_EQ(ml.inner["MemoryLobbyIds"][0].get<int64_t>(), 9001LL);
            }
        }
        Reply il = api(http, &s, 4000);
        CHECK(VERIFY_REPLY(il, 4000));
        if (il.parsed) {
            CHECK(il.inner.contains("ItemDBs") && il.inner["ItemDBs"].is_array() && il.inner["ItemDBs"].size() == 1);
            if (il.inner.contains("ItemDBs") && il.inner["ItemDBs"].is_array() && il.inner["ItemDBs"].size() == 1) {
                EXPECT_INT(il.inner["ItemDBs"][0], "UniqueId", 30001);
                EXPECT_INT(il.inner["ItemDBs"][0], "StackCount", 15);
            }
            EXPECT_EMPTY_ARR(il.inner, "ExpiryItemDBs");
        }
        Reply cl = api(http, &s, 2000);
        CHECK(VERIFY_REPLY(cl, 2000));
        if (cl.parsed) {
            CHECK(cl.inner.contains("CharacterDBs") && cl.inner["CharacterDBs"].is_array() && cl.inner["CharacterDBs"].size() == 1);
            if (cl.inner.contains("CharacterDBs") && cl.inner["CharacterDBs"].is_array() && cl.inner["CharacterDBs"].size() == 1) {
                EXPECT_INT(cl.inner["CharacterDBs"][0], "UniqueId", 10001);
                EXPECT_INT(cl.inner["CharacterDBs"][0], "ServerId", charServerId);
            }
            EXPECT_EMPTY_ARR(cl.inner, "TSSCharacterDBs");
            EXPECT_EMPTY_ARR(cl.inner, "WeaponDBs");
            EXPECT_EMPTY_ARR(cl.inner, "CostumeDBs");
        }
        Reply el = api(http, &s, 3000);
        CHECK(VERIFY_REPLY(el, 3000));
        if (el.parsed) {
            CHECK(el.inner.contains("EquipmentDBs") && el.inner["EquipmentDBs"].is_array() && el.inner["EquipmentDBs"].size() == 1);
            if (el.inner.contains("EquipmentDBs") && el.inner["EquipmentDBs"].is_array() && el.inner["EquipmentDBs"].size() == 1) {
                EXPECT_INT(el.inner["EquipmentDBs"][0], "UniqueId", 20002);
                EXPECT_INT(el.inner["EquipmentDBs"][0], "StackCount", 2);
            }
        }
    }

    // representative character + comment
    {
        Reply rep = api(http, &s, 1004, json{{"RepresentCharacterServerId", charServerId}, {"Comment", "Hi"}});
        CHECK(VERIFY_REPLY(rep, 1004));
        if (rep.parsed) {
            EXPECT_INT(rep.inner["AccountDB"], "RepresentCharacterServerId", charServerId);
            EXPECT_STR(rep.inner["AccountDB"], "Comment", "Hi");
            CHECK(rep.inner.contains("RepresentCharacterDB") && rep.inner["RepresentCharacterDB"].is_object());
            if (rep.inner.contains("RepresentCharacterDB") && rep.inner["RepresentCharacterDB"].is_object()) {
                EXPECT_INT(rep.inner["RepresentCharacterDB"], "ServerId", charServerId);
                EXPECT_INT(rep.inner["RepresentCharacterDB"], "UniqueId", 10001);
            }
        }
    }

    // Echelon save/list
    {
        json ech;
        ech["EchelonType"] = 1;
        ech["EchelonNumber"] = 1;
        ech["ExtensionType"] = 0;
        ech["MainSlotServerIds"] = json::array({charServerId, 0, 0, 0});
        ech["SupportSlotServerIds"] = json::array({0, 0});
        ech["LeaderServerId"] = charServerId;
        Reply es = api(http, &s, 5001, json{{"EchelonDB", ech}});
        CHECK(VERIFY_REPLY(es, 5001));
        if (es.parsed) {
            CHECK(es.inner.contains("EchelonDB") && es.inner["EchelonDB"].is_object());
            if (es.inner.contains("EchelonDB") && es.inner["EchelonDB"].is_object()) {
                EXPECT_INT(es.inner["EchelonDB"], "EchelonType", 1);
                EXPECT_INT(es.inner["EchelonDB"], "LeaderServerId", charServerId);
            }
        }
        Reply el = api(http, &s, 5000);
        CHECK(VERIFY_REPLY(el, 5000));
        if (el.parsed) {
            CHECK(el.inner.contains("EchelonDBs") && el.inner["EchelonDBs"].is_array() && el.inner["EchelonDBs"].size() == 1);
            if (el.inner.contains("EchelonDBs") && el.inner["EchelonDBs"].is_array() && el.inner["EchelonDBs"].size() == 1) {
                EXPECT_INT(el.inner["EchelonDBs"][0], "LeaderServerId", charServerId);
                CHECK(el.inner["EchelonDBs"][0].contains("MainSlotServerIds") && el.inner["EchelonDBs"][0]["MainSlotServerIds"][0].get<int64_t>() == charServerId);
            }
            CHECK(el.inner.contains("ArenaEchelonDB") && el.inner["ArenaEchelonDB"].is_object());
        }
        Reply esBad = api(http, &s, 5001, json::object());
        CHECK(VERIFY_ERROR(esBad, 500));
        Reply esBad2 = api(http, &s, 5001, json{{"EchelonDB", 5}});
        CHECK(VERIFY_ERROR(esBad2, 500));
    }

    // LoginSync now carries the seeded content
    {
        Reply ls = api(http, &s, 1019);
        CHECK(VERIFY_REPLY(ls, 1019));
        if (ls.parsed) {
            if (const json* c = REQUIRE_CHILD(ls.inner, "CharacterListResponse")) {
                CHECK(c->contains("CharacterDBs") && (*c)["CharacterDBs"].is_array() && (*c)["CharacterDBs"].size() == 1);
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "EquipmentItemListResponse")) {
                CHECK(c->contains("EquipmentDBs") && (*c)["EquipmentDBs"].is_array() && (*c)["EquipmentDBs"].size() == 1);
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "EchelonListResponse")) {
                CHECK(c->contains("EchelonDBs") && (*c)["EchelonDBs"].is_array() && (*c)["EchelonDBs"].size() == 1);
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "MemoryLobbyListResponse")) {
                CHECK(c->contains("MemoryLobbyDBs") && (*c)["MemoryLobbyDBs"].is_array() && (*c)["MemoryLobbyDBs"].size() == 1);
                CHECK(c->contains("MemoryLobbyIds") && (*c)["MemoryLobbyIds"].is_array() && (*c)["MemoryLobbyIds"].size() == 1);
            }
            if (const json* c = REQUIRE_CHILD(ls.inner, "AccountCurrencySyncResponse")) {
                if (c->contains("AccountCurrencyDB") && (*c)["AccountCurrencyDB"].is_object()) {
                    EXPECT_INT((*c)["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", 550);
                    EXPECT_INT((*c)["AccountCurrencyDB"]["CurrencyDict"], "Gold", 1250);
                }
            }
            CHECK(!ls.inner.contains("ItemListResponse"));
        }
        json det = adminGetJson(http, base);
        CHECK(det.contains("characters") && det["characters"].is_array() && det["characters"].size() == 1);
        CHECK(det.contains("equipment") && det["equipment"].is_array() && det["equipment"].size() == 1);
        CHECK(det.contains("items") && det["items"].is_array() && det["items"].size() == 1);
        CHECK(det.contains("memoryLobbyIds") && det["memoryLobbyIds"].is_array() && det["memoryLobbyIds"].size() == 1);
    }
}

// ---------------------------------------------------------------------------
// Integration: mail flow
// ---------------------------------------------------------------------------

void testMailFlow(httplib::Client& http, App& app) {
    (void)app;
    Session s = createSession(http, 800003, "mail-token");
    if (s.accountId == 0) return;
    const std::string base = "/api/admin/accounts/" + std::to_string(s.accountId);
    const json pagingBody = json{{"IsReadMail", false}, {"PivotTime", "9999-12-31T23:59:59.9999999"}, {"PivotIndex", 0},
                                 {"mailSortingRule", 0}, {"IsDescending", true}};
    const json pagingBodyRead = json{{"IsReadMail", true}, {"PivotTime", "9999-12-31T23:59:59.9999999"}, {"PivotIndex", 0},
                                      {"mailSortingRule", 0}, {"IsDescending", true}};

    // baseline mailbox is empty
    {
        Reply mc0 = api(http, &s, 7001);
        CHECK(VERIFY_REPLY(mc0, 7001));
        if (mc0.parsed) {
            CHECK(!mc0.inner.contains("Count"));
            CHECK(!mc0.inner.contains("CommonMailCount"));
            CHECK(!mc0.inner.contains("SemiPermanentMailCount"));
            CHECK(!mc0.inner.contains("ServerNotification"));
            CHECK(mc0.inner.contains("ServerTimeTicks"));
        }
        Reply ml0 = api(http, &s, 7000, pagingBody);
        CHECK(VERIFY_REPLY(ml0, 7000));
        if (ml0.parsed) {
            CHECK(!ml0.inner.contains("MailDBs"));
            CHECK(!ml0.inner.contains("Count"));
        }
        Reply mls0 = api(http, &s, 7003, pagingBody);
        CHECK(VERIFY_REPLY(mls0, 7003));
        if (mls0.parsed) {
            EXPECT_EMPTY_ARR(mls0.inner, "MailDBs");
            CHECK(!mls0.inner.contains("Count"));
        }
    }

    // admin sends one mail with two parcels
    int64_t mailId = 0;
    {
        json mb;
        mb["type"] = 0;
        mb["sender"] = "Arona";
        mb["comment"] = "Welcome to Millennium";
        mb["parcels"] = json::array({
            json{{"type", "Currency"}, {"id", "GemPaid"}, {"amount", 100}},
            json{{"type", "Item"}, {"id", 40001}, {"amount", 2}},
        });
        json r = adminPostJson(http, base + "/mail", mb);
        EXPECT_BOOL(r, "ok", true);
        if (r.contains("mail") && r["mail"].is_object()) {
            const json& m = r["mail"];
            mailId = m.value("ServerId", 0LL);
            CHECK(mailId > 0);
            EXPECT_INT(m, "AccountServerId", s.accountId);
            EXPECT_STR(m, "Sender", "Arona");
            EXPECT_STR(m, "Comment", "Welcome to Millennium");
            CHECK(m.contains("SendDate") && m["SendDate"].is_string());
            CHECK(m.contains("ExpireDate") && m["ExpireDate"].is_string());
            CHECK(!m.contains("ReceiptDate"));
            CHECK(m.contains("LocalizedSender") && m["LocalizedSender"].is_object());
            if (m.contains("LocalizedSender") && m["LocalizedSender"].is_object()) EXPECT_STR(m["LocalizedSender"], "En", "Arona");
            CHECK(m.contains("ParcelInfos") && m["ParcelInfos"].is_array() && m["ParcelInfos"].size() == 2);
            if (m.contains("ParcelInfos") && m["ParcelInfos"].is_array() && m["ParcelInfos"].size() == 2) {
                EXPECT_INT(m["ParcelInfos"][0]["Key"], "Type", 2);
                EXPECT_INT(m["ParcelInfos"][0]["Key"], "Id", 2);
                EXPECT_INT(m["ParcelInfos"][0], "Amount", 100);
                EXPECT_INT(m["ParcelInfos"][1]["Key"], "Type", 4);
                EXPECT_INT(m["ParcelInfos"][1]["Key"], "Id", 40001);
                EXPECT_INT(m["ParcelInfos"][1], "Amount", 2);
            }
        } else {
            reportFail("admin mail response missing mail object: " + r.dump().substr(0, 200), __FILE__, __LINE__);
        }
    }

    // Mail_Check: first report consumes NewMailArrived (4) on top of baseline HasUnreadMail (8)
    {
        Reply mc1 = api(http, &s, 7001);
        CHECK(VERIFY_REPLY(mc1, 7001));
        if (mc1.parsed) {
            EXPECT_INT(mc1.inner, "CommonMailCount", 1);
            CHECK(!mc1.inner.contains("Count"));
            CHECK(!mc1.inner.contains("SemiPermanentMailCount"));
            EXPECT_INT(mc1.inner, "ServerNotification", 12);
        }
        Reply mc2 = api(http, &s, 7001);
        CHECK(VERIFY_REPLY(mc2, 7001));
        if (mc2.parsed) {
            EXPECT_INT(mc2.inner, "CommonMailCount", 1);
            EXPECT_INT(mc2.inner, "ServerNotification", 8);
        }
    }

    // Mail_List unread
    {
        Reply ml1 = api(http, &s, 7000, pagingBody);
        CHECK(VERIFY_REPLY(ml1, 7000));
        if (ml1.parsed) {
            EXPECT_INT(ml1.inner, "Count", 1);
            CHECK(ml1.inner.contains("MailDBs") && ml1.inner["MailDBs"].is_array() && ml1.inner["MailDBs"].size() == 1);
            if (ml1.inner.contains("MailDBs") && ml1.inner["MailDBs"].is_array() && ml1.inner["MailDBs"].size() == 1) {
                const json& m = ml1.inner["MailDBs"][0];
                EXPECT_INT(m, "ServerId", mailId);
                EXPECT_INT(m, "AccountServerId", s.accountId);
                EXPECT_STR(m, "Comment", "Welcome to Millennium");
                CHECK(!m.contains("ReceiptDate"));
                CHECK(m.contains("SendDate") && m["SendDate"].is_string() && m["SendDate"].get<std::string>().size() == 19);
                CHECK(m.contains("ExpireDate") && m["ExpireDate"].is_string());
                CHECK(m.contains("ParcelInfos") && m["ParcelInfos"].is_array() && m["ParcelInfos"].size() == 2);
                CHECK(m.contains("LocalizedComment") && m["LocalizedComment"].is_object());
            }
            EXPECT_INT(ml1.inner, "ServerNotification", 8);
        }
        Reply mlRead0 = api(http, &s, 7000, pagingBodyRead);
        CHECK(VERIFY_REPLY(mlRead0, 7000));
        if (mlRead0.parsed) {
            CHECK(!mlRead0.inner.contains("MailDBs"));
            CHECK(!mlRead0.inner.contains("Count"));
        }
    }

    // Notification_LobbyCheck
    {
        Reply nl = api(http, &s, 36000);
        CHECK(VERIFY_REPLY(nl, 36000));
        if (nl.parsed) {
            EXPECT_INT(nl.inner, "UnreadMailCount", 1);
            EXPECT_INT(nl.inner, "UnreadCommonMailCount", 1);
            CHECK(!nl.inner.contains("UnreadSemiPermanentMailCount"));
            EXPECT_EMPTY_ARR(nl.inner, "EventRewardIncreaseDBs");
            EXPECT_INT(nl.inner, "ServerNotification", 8);
        }
    }

    // before receiving: currency and items untouched
    {
        Reply cs = api(http, &s, 1003);
        CHECK(VERIFY_REPLY(cs, 1003));
        if (cs.parsed && cs.inner.contains("AccountCurrencyDB") && cs.inner["AccountCurrencyDB"].is_object()) {
            EXPECT_INT(cs.inner["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", 0);
            EXPECT_INT(cs.inner["AccountCurrencyDB"]["CurrencyDict"], "Gem", 0);
        }
        Reply il = api(http, &s, 4000);
        CHECK(VERIFY_REPLY(il, 4000));
        if (il.parsed) EXPECT_EMPTY_ARR(il.inner, "ItemDBs");
    }

    // Mail_Receive grants parcels and marks read
    {
        Reply mr = api(http, &s, 7002, json{{"MailServerIds", json::array({mailId, mailId})}});
        CHECK(VERIFY_REPLY(mr, 7002));
        if (mr.parsed) {
            CHECK(mr.inner.contains("MailServerIds") && mr.inner["MailServerIds"].is_array() && mr.inner["MailServerIds"].size() == 2);
            if (mr.inner.contains("MailServerIds") && mr.inner["MailServerIds"].is_array() && mr.inner["MailServerIds"].size() == 2) {
                CHECK_EQ(mr.inner["MailServerIds"][0].get<int64_t>(), mailId);
                CHECK_EQ(mr.inner["MailServerIds"][1].get<int64_t>(), mailId);
            }
            EXPECT_EMPTY_ARR(mr.inner, "BattlePassInfoDBs");
            CHECK(mr.inner.contains("ParcelResultDB") && mr.inner["ParcelResultDB"].is_object());
            if (mr.inner.contains("ParcelResultDB") && mr.inner["ParcelResultDB"].is_object()) {
                const json& pr = mr.inner["ParcelResultDB"];
                CHECK(pr.contains("AccountCurrencyDB") && pr["AccountCurrencyDB"].is_object());
                if (pr.contains("AccountCurrencyDB") && pr["AccountCurrencyDB"].is_object()) {
                    const json& cd = pr["AccountCurrencyDB"]["CurrencyDict"];
                    EXPECT_INT(cd, "GemPaid", 100);
                    EXPECT_INT(cd, "GemBonus", 0);
                    EXPECT_INT(cd, "Gem", 100);
                    EXPECT_INT(cd, "Gold", 0);
                }
                CHECK(pr.contains("ItemDBs") && pr["ItemDBs"].is_object() && pr["ItemDBs"].size() == 1);
                if (pr.contains("ItemDBs") && pr["ItemDBs"].is_object() && pr["ItemDBs"].size() == 1) {
                    const json& it = pr["ItemDBs"].begin().value();
                    EXPECT_INT(it, "UniqueId", 40001);
                    EXPECT_INT(it, "StackCount", 2);
                }
                CHECK(pr.contains("DisplaySequence") && pr["DisplaySequence"].is_array() && pr["DisplaySequence"].size() == 2);
                CHECK(pr.contains("ParcelForMission") && pr["ParcelForMission"].is_array() && pr["ParcelForMission"].size() == 2);
                CHECK(!pr.contains("RemovedItemIds"));
            }
            EXPECT_INT(mr.inner, "ServerNotification", 8);
        }
    }

    // after receiving: box empty, unread history keeps the mail
    {
        Reply mc3 = api(http, &s, 7001);
        CHECK(VERIFY_REPLY(mc3, 7001));
        if (mc3.parsed) {
            CHECK(!mc3.inner.contains("CommonMailCount"));
            CHECK(!mc3.inner.contains("ServerNotification"));
        }
        Reply ml2 = api(http, &s, 7000, pagingBody);
        CHECK(VERIFY_REPLY(ml2, 7000));
        if (ml2.parsed) {
            CHECK(!ml2.inner.contains("MailDBs"));
            CHECK(!ml2.inner.contains("Count"));
            CHECK(!ml2.inner.contains("ServerNotification"));
        }
        Reply mlRead1 = api(http, &s, 7000, pagingBodyRead);
        CHECK(VERIFY_REPLY(mlRead1, 7000));
        if (mlRead1.parsed) {
            EXPECT_INT(mlRead1.inner, "Count", 1);
            CHECK(mlRead1.inner.contains("MailDBs") && mlRead1.inner["MailDBs"].is_array() && mlRead1.inner["MailDBs"].size() == 1);
            if (mlRead1.inner.contains("MailDBs") && mlRead1.inner["MailDBs"].is_array() && mlRead1.inner["MailDBs"].size() == 1) {
                const json& m = mlRead1.inner["MailDBs"][0];
                EXPECT_INT(m, "ServerId", mailId);
                CHECK(m.contains("ReceiptDate") && m["ReceiptDate"].is_string());
            }
        }
        Reply il = api(http, &s, 4000);
        CHECK(VERIFY_REPLY(il, 4000));
        if (il.parsed) {
            CHECK(il.inner.contains("ItemDBs") && il.inner["ItemDBs"].is_array() && il.inner["ItemDBs"].size() == 1);
            if (il.inner.contains("ItemDBs") && il.inner["ItemDBs"].is_array() && il.inner["ItemDBs"].size() == 1) {
                EXPECT_INT(il.inner["ItemDBs"][0], "UniqueId", 40001);
                EXPECT_INT(il.inner["ItemDBs"][0], "StackCount", 2);
            }
        }
    }

    // re-receiving an already claimed mail grants nothing
    {
        Reply mr2 = api(http, &s, 7002, json{{"MailServerIds", json::array({mailId})}});
        CHECK(VERIFY_REPLY(mr2, 7002));
        if (mr2.parsed) {
            CHECK(mr2.inner.contains("ParcelResultDB") && mr2.inner["ParcelResultDB"].is_object());
            if (mr2.inner.contains("ParcelResultDB") && mr2.inner["ParcelResultDB"].is_object()) {
                const json& pr = mr2.inner["ParcelResultDB"];
                if (pr.contains("AccountCurrencyDB") && pr["AccountCurrencyDB"].is_object()) {
                    EXPECT_INT(pr["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", 100);
                    EXPECT_INT(pr["AccountCurrencyDB"]["CurrencyDict"], "Gem", 100);
                }
                CHECK(!pr.contains("ItemDBs"));
            }
            EXPECT_EMPTY_ARR(mr2.inner, "BattlePassInfoDBs");
            CHECK(!mr2.inner.contains("ServerNotification"));
        }
        Reply unknown = api(http, &s, 7002, json{{"MailServerIds", json::array({987654321})}});
        CHECK(VERIFY_REPLY(unknown, 7002));
        if (unknown.parsed) {
            CHECK(unknown.inner.contains("ParcelResultDB"));
            EXPECT_EMPTY_ARR(unknown.inner, "BattlePassInfoDBs");
        }
    }

    // semi-permanent mail
    {
        json sb;
        sb["type"] = 11;
        sb["sender"] = "Arona";
        sb["comment"] = "Monthly";
        sb["isSemi"] = true;
        sb["parcels"] = json::array({json{{"type", "Currency"}, {"id", "Gold"}, {"amount", 50}}});
        json r = adminPostJson(http, base + "/mail", sb);
        EXPECT_BOOL(r, "ok", true);
        int64_t semiId = r.contains("mail") && r["mail"].is_object() ? r["mail"].value("ServerId", 0LL) : 0;
        CHECK(semiId > 0);
        Reply mcs = api(http, &s, 7001);
        CHECK(VERIFY_REPLY(mcs, 7001));
        if (mcs.parsed) {
            CHECK(!mcs.inner.contains("CommonMailCount"));
            EXPECT_INT(mcs.inner, "SemiPermanentMailCount", 1);
        }
        Reply sl = api(http, &s, 7003, pagingBody);
        CHECK(VERIFY_REPLY(sl, 7003));
        if (sl.parsed) {
            EXPECT_INT(sl.inner, "Count", 1);
            CHECK(sl.inner.contains("MailDBs") && sl.inner["MailDBs"].is_array() && sl.inner["MailDBs"].size() == 1);
            if (sl.inner.contains("MailDBs") && sl.inner["MailDBs"].is_array() && sl.inner["MailDBs"].size() == 1) {
                EXPECT_INT(sl.inner["MailDBs"][0], "ServerId", semiId);
            }
        }
        // regular Mail_List and Mail_Receive skip semi mail
        Reply mlc = api(http, &s, 7000, pagingBody);
        CHECK(VERIFY_REPLY(mlc, 7000));
        if (mlc.parsed) CHECK(!mlc.inner.contains("MailDBs"));
        Reply mrSemi = api(http, &s, 7002, json{{"MailServerIds", json::array({semiId})}});
        CHECK(VERIFY_REPLY(mrSemi, 7002));
        if (mrSemi.parsed && mrSemi.inner.contains("ParcelResultDB") && mrSemi.inner["ParcelResultDB"].is_object() && mrSemi.inner["ParcelResultDB"].contains("AccountCurrencyDB")) {
            EXPECT_INT(mrSemi.inner["ParcelResultDB"]["AccountCurrencyDB"]["CurrencyDict"], "Gold", 0);
        }
        // still listed in semi box
        Reply slStill = api(http, &s, 7003, pagingBody);
        CHECK(VERIFY_REPLY(slStill, 7003));
        if (slStill.parsed) EXPECT_INT(slStill.inner, "Count", 1);
        // receive semi-permanent
        Reply rs = api(http, &s, 7004, json{{"MailDBId", semiId}});
        CHECK(VERIFY_REPLY(rs, 7004));
        if (rs.parsed) {
            EXPECT_INT(rs.inner, "MailDBId", semiId);
            CHECK(rs.inner.contains("ParcelResultDB") && rs.inner["ParcelResultDB"].is_object());
            if (rs.inner.contains("ParcelResultDB") && rs.inner["ParcelResultDB"].is_object() && rs.inner["ParcelResultDB"].contains("AccountCurrencyDB")) {
                EXPECT_INT(rs.inner["ParcelResultDB"]["AccountCurrencyDB"]["CurrencyDict"], "Gold", 50);
            }
        }
        Reply sl2 = api(http, &s, 7003, pagingBody);
        CHECK(VERIFY_REPLY(sl2, 7003));
        if (sl2.parsed) {
            EXPECT_EMPTY_ARR(sl2.inner, "MailDBs");
            CHECK(!sl2.inner.contains("Count"));
        }
        Reply rsBad = api(http, &s, 7004, json{{"MailDBId", 123456789}});
        CHECK(VERIFY_ERROR(rsBad, 7000));
    }
}

// ---------------------------------------------------------------------------
// Integration: mail paging, expiry, deletion, forced notification flags
// ---------------------------------------------------------------------------

void testMailPagingAndFlags(httplib::Client& http, App& app) {
    (void)app;
    Session s = createSession(http, 800004, "paging-token");
    if (s.accountId == 0) return;
    const std::string base = "/api/admin/accounts/" + std::to_string(s.accountId);

    auto sendMail = [&](const std::string& comment, const std::string& sendDate, const std::string& expireDate) -> int64_t {
        json b;
        b["comment"] = comment;
        b["sendDate"] = sendDate;
        b["expireDate"] = expireDate;
        json r = adminPostJson(http, base + "/mail", b);
        if (!r.value("ok", false)) return 0;
        if (!r.contains("mail") || !r["mail"].is_object()) return 0;
        return r["mail"].value("ServerId", 0LL);
    };
    int64_t m1 = sendMail("A", "2030-07-28T22:03:12", "2099-01-01T00:00:00");
    int64_t m2 = sendMail("B", "2030-07-28T22:03:00", "2097-06-01T00:00:00");
    int64_t m3 = sendMail("C", "2030-07-28T22:02:53", "2098-09-01T00:00:00");
    int64_t mExpired = sendMail("Expired", "2020-01-01T00:00:00", "2020-01-02T00:00:00");
    CHECK(m1 > 0 && m2 > 0 && m3 > 0 && mExpired > 0);

    auto listComments = [&](const json& body) -> std::vector<std::string> {
        std::vector<std::string> out;
        Reply r = api(http, &s, 7000, body);
        CHECK(VERIFY_REPLY(r, 7000));
        if (!r.parsed) return out;
        if (r.inner.contains("MailDBs") && r.inner["MailDBs"].is_array()) {
            for (const auto& m : r.inner["MailDBs"]) out.push_back(m.value("Comment", ""));
        }
        return out;
    };
    auto makeListing = [](bool isRead, bool desc, const std::string& pivot, int rule) {
        return json{{"IsReadMail", isRead}, {"PivotTime", pivot}, {"PivotIndex", 0}, {"mailSortingRule", rule}, {"IsDescending", desc}};
    };

    // expired mail excluded from mailbox count and list
    {
        Reply mc = api(http, &s, 7001);
        CHECK(VERIFY_REPLY(mc, 7001));
        if (mc.parsed) EXPECT_INT(mc.inner, "CommonMailCount", 3);
    }
    // desc page 1 (sentinel pivot is unbounded)
    {
        Reply r = api(http, &s, 7000, makeListing(false, true, "9999-12-31T23:59:59.9999999", 0));
        CHECK(VERIFY_REPLY(r, 7000));
        if (r.parsed) {
            EXPECT_INT(r.inner, "Count", 3);
            std::vector<std::string> got;
            if (r.inner.contains("MailDBs") && r.inner["MailDBs"].is_array()) {
                for (const auto& m : r.inner["MailDBs"]) got.push_back(m.value("Comment", ""));
            }
            CHECK(got == (std::vector<std::string>{"A", "B", "C"}));
        }
    }
    // desc page 2 inclusive pivot
    {
        Reply r = api(http, &s, 7000, makeListing(false, true, "2030-07-28T22:02:53", 0));
        CHECK(VERIFY_REPLY(r, 7000));
        if (r.parsed) {
            EXPECT_INT(r.inner, "Count", 3);
            std::vector<std::string> got;
            if (r.inner.contains("MailDBs") && r.inner["MailDBs"].is_array()) {
                for (const auto& m : r.inner["MailDBs"]) got.push_back(m.value("Comment", ""));
            }
            CHECK(got == (std::vector<std::string>{"C"}));
        }
    }
    // asc page 1
    {
        Reply r = api(http, &s, 7000, makeListing(false, false, "9999-12-31T23:59:59.9999999", 0));
        CHECK(VERIFY_REPLY(r, 7000));
        if (r.parsed) {
            EXPECT_INT(r.inner, "Count", 3);
            std::vector<std::string> got;
            if (r.inner.contains("MailDBs") && r.inner["MailDBs"].is_array()) {
                for (const auto& m : r.inner["MailDBs"]) got.push_back(m.value("Comment", ""));
            }
            CHECK(got == (std::vector<std::string>{"C", "B", "A"}));
        }
    }
    // asc page 2 pivot inclusive
    {
        Reply r = api(http, &s, 7000, makeListing(false, false, "2030-07-28T22:03:00", 0));
        CHECK(VERIFY_REPLY(r, 7000));
        if (r.parsed) {
            EXPECT_INT(r.inner, "Count", 3);
            std::vector<std::string> got;
            if (r.inner.contains("MailDBs") && r.inner["MailDBs"].is_array()) {
                for (const auto& m : r.inner["MailDBs"]) got.push_back(m.value("Comment", ""));
            }
            CHECK(got == (std::vector<std::string>{"B", "A"}));
        }
    }
    // sortingRule = 1 sorts by ExpireDate
    {
        std::vector<std::string> got = listComments(makeListing(false, true, "9999-12-31T23:59:59.9999999", 1));
        CHECK(got == (std::vector<std::string>{"A", "C", "B"}));
    }

    // admin detail sees all four mails incl. expired
    {
        json det = adminGetJson(http, base);
        CHECK(det.contains("mails") && det["mails"].is_array() && det["mails"].size() == 4);
    }

    // delete one mail
    {
        json del = adminDeleteJson(http, base + "/mails/" + std::to_string(m2));
        EXPECT_BOOL(del, "ok", true);
        Reply r = api(http, &s, 7000, makeListing(false, true, "9999-12-31T23:59:59.9999999", 0));
        CHECK(VERIFY_REPLY(r, 7000));
        if (r.parsed) {
            EXPECT_INT(r.inner, "Count", 2);
            std::vector<std::string> got;
            if (r.inner.contains("MailDBs") && r.inner["MailDBs"].is_array()) {
                for (const auto& m : r.inner["MailDBs"]) got.push_back(m.value("Comment", ""));
            }
            CHECK(got == (std::vector<std::string>{"A", "C"}));
        }
        json det = adminGetJson(http, base);
        CHECK(det.contains("mails") && det["mails"].is_array() && det["mails"].size() == 3);
        json delAgain = adminDeleteJson(http, base + "/mails/" + std::to_string(m2));
        EXPECT_BOOL(delAgain, "ok", true);
    }

    // forced notification flags
    {
        json f = adminPostJson(http, base + "/flags", json{{"add", 2048}});
        EXPECT_BOOL(f, "ok", true);
        EXPECT_INT(f, "forcedFlags", 2048);
        Reply si = api(http, &s, 2);
        CHECK(VERIFY_REPLY(si, 2));
        if (si.parsed) EXPECT_INT(si.inner, "ServerNotification", 2048 + 8);

        Reply ts = api(http, &s, 3);
        CHECK(VERIFY_REPLY(ts, 3));
        if (ts.parsed) {
            CHECK(!ts.inner.contains("ServerNotification"));
            CHECK(ts.inner.contains("ServerTimeTicks"));
            int64_t stt = ts.inner.value("ServerTimeTicks", 0LL);
            EXPECT_INT(ts.inner, "ReceiveTick", stt);
            CHECK(ts.inner.contains("EchoSendTick") && ts.inner["EchoSendTick"].get<int64_t>() > 0);
        }
        Reply tut = api(http, &s, 1005);
        CHECK(VERIFY_REPLY(tut, 1005));
        if (tut.parsed) CHECK(!tut.inner.contains("ServerNotification"));
        Reply pq = api(http, &s, 37000);
        CHECK(VERIFY_REPLY(pq, 37000));
        if (pq.parsed) CHECK(!pq.inner.contains("ServerNotification"));
        Reply ps = api(http, &s, 37001, json{{"Answer", 1}});
        CHECK(VERIFY_REPLY(ps, 37001));
        if (ps.parsed) CHECK(!ps.inner.contains("ServerNotification"));
        Reply cs = api(http, &s, 1003);
        CHECK(VERIFY_REPLY(cs, 1003));
        if (cs.parsed) EXPECT_INT(cs.inner, "ServerNotification", 2048 + 8);

        json f2 = adminPostJson(http, base + "/flags", json{{"flags", 512}});
        EXPECT_INT(f2, "forcedFlags", 512);
        Reply si2 = api(http, &s, 2);
        CHECK(VERIFY_REPLY(si2, 2));
        if (si2.parsed) EXPECT_INT(si2.inner, "ServerNotification", 512 + 8);

        json f3 = adminPostJson(http, base + "/flags", json{{"flags", 0}});
        EXPECT_INT(f3, "forcedFlags", 0);
        Reply si3 = api(http, &s, 2);
        CHECK(VERIFY_REPLY(si3, 2));
        if (si3.parsed) EXPECT_INT(si3.inner, "ServerNotification", 8);

        adminPostJson(http, base + "/flags", json::object(), 400);
    }
}

// ---------------------------------------------------------------------------
// Integration: birthday mail & level rewards
// ---------------------------------------------------------------------------

void testBirthdayAndLevelRewards(httplib::Client& http, App& app) {
    (void)app;
    Session s = createSession(http, 800005, "birthday-token");
    if (s.accountId == 0) return;
    const std::string base = "/api/admin/accounts/" + std::to_string(s.accountId);

    Reply r1 = api(http, &s, 1023);
    CHECK(VERIFY_REPLY(r1, 1023));
    json det = adminGetJson(http, base);
    int64_t mailId = 0;
    CHECK(det.contains("mails") && det["mails"].is_array() && det["mails"].size() == 1);
    if (det.contains("mails") && det["mails"].is_array() && det["mails"].size() == 1) {
        const json& m = det["mails"][0];
        mailId = m.value("ServerId", 0LL);
        EXPECT_INT(m, "Type", 25);
        EXPECT_STR(m, "Sender", "Arona");
        EXPECT_STR(m, "Comment", "Happy Birthday!");
        CHECK(m.contains("ParcelInfos") && m["ParcelInfos"].is_array() && m["ParcelInfos"].size() == 1);
        if (m.contains("ParcelInfos") && m["ParcelInfos"].is_array() && m["ParcelInfos"].size() == 1) {
            EXPECT_INT(m["ParcelInfos"][0]["Key"], "Type", 2);
            EXPECT_INT(m["ParcelInfos"][0]["Key"], "Id", 2);
            EXPECT_INT(m["ParcelInfos"][0], "Amount", 600);
        }
        CHECK(m.contains("SendDate") && m.contains("ExpireDate"));
        CHECK(!m.contains("ReceiptDate"));
    }
    // second call in the same year sends nothing
    api(http, &s, 1023);
    det = adminGetJson(http, base);
    CHECK(det.contains("mails") && det["mails"].is_array() && det["mails"].size() == 1);

    // claim birthday mail
    Reply mr = api(http, &s, 7002, json{{"MailServerIds", json::array({mailId})}});
    CHECK(VERIFY_REPLY(mr, 7002));
    if (mr.parsed && mr.inner.contains("ParcelResultDB") && mr.inner["ParcelResultDB"].is_object() && mr.inner["ParcelResultDB"].contains("AccountCurrencyDB")) {
        const json& cd = mr.inner["ParcelResultDB"]["AccountCurrencyDB"]["CurrencyDict"];
        EXPECT_INT(cd, "GemPaid", 600);
        EXPECT_INT(cd, "Gem", 600);
    }
    // still no second birthday mail
    api(http, &s, 1023);
    det = adminGetJson(http, base);
    CHECK(det.contains("mails") && det["mails"].is_array() && det["mails"].size() == 1);
    // deleting does not allow re-request within the same year
    adminDeleteJson(http, base + "/mails/" + std::to_string(mailId));
    api(http, &s, 1023);
    det = adminGetJson(http, base);
    CHECK(det.contains("mails") && det["mails"].is_array() && det["mails"].empty());
}

// ---------------------------------------------------------------------------
// Integration: session errors, reset/create, admin auth
// ---------------------------------------------------------------------------

void testSessionErrorsResetAndAdminAuth(httplib::Client& http, App& app) {
    Session s = createSession(http, 800006, "session-token");
    if (s.accountId == 0) return;
    const std::string base = "/api/admin/accounts/" + std::to_string(s.accountId);

    // session validation
    {
        Reply r = sendRequest(http, json{{"Protocol", 1003}});
        CHECK(VERIFY_ERROR(r, 3));
        Session wrong{s.accountId, "bad-token"};
        Reply r2 = api(http, &wrong, 1003);
        CHECK(VERIFY_ERROR(r2, 3));
        Session ghost{987654321, "whatever"};
        Reply r3 = api(http, &ghost, 1003);
        CHECK(VERIFY_ERROR(r3, 3));
        Reply r4 = api(http, &s, 1008);
        CHECK(VERIFY_ERROR(r4, 500));
        Reply r5 = api(http, &s, 0);
        CHECK(VERIFY_ERROR(r5, 500));
        Reply r6 = api(http, &s, 1003, json::object());
        CHECK(VERIFY_REPLY(r6, 1003));
    }

    // seed content then Account_Reset
    {
        adminPostJson(http, base + "/currency", json{{"currencyType", "GemPaid"}, {"amount", 321}});
        adminPostJson(http, base + "/items", json{{"uniqueId", 30005}, {"amount", 1}});
        adminPostJson(http, base + "/mail", json{{"comment", "temp"}});
        Reply rst = api(http, &s, 1022);
        CHECK(VERIFY_REPLY(rst, 1022));
        Reply cs = api(http, &s, 1003);
        CHECK(VERIFY_REPLY(cs, 1003));
        if (cs.parsed && cs.inner.contains("AccountCurrencyDB") && cs.inner["AccountCurrencyDB"].is_object()) {
            EXPECT_INT(cs.inner["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", 0);
            EXPECT_INT(cs.inner["AccountCurrencyDB"]["CurrencyDict"], "Gem", 0);
            EXPECT_INT(cs.inner["AccountCurrencyDB"]["CurrencyDict"], "Gold", 0);
        }
        Reply il = api(http, &s, 4000);
        CHECK(VERIFY_REPLY(il, 4000));
        if (il.parsed) EXPECT_EMPTY_ARR(il.inner, "ItemDBs");
        Reply mc = api(http, &s, 7001);
        CHECK(VERIFY_REPLY(mc, 7001));
        if (mc.parsed) CHECK(!mc.inner.contains("CommonMailCount"));
        Reply au = api(http, &s, 1002);
        CHECK(VERIFY_REPLY(au, 1002));
        if (au.parsed && au.inner.contains("AccountDB") && au.inner["AccountDB"].is_object()) {
            CHECK(!au.inner["AccountDB"].contains("Nickname"));
            EXPECT_INT(au.inner["AccountDB"], "Level", 1);
        }
        Reply gt = api(http, &s, 1005);
        CHECK(VERIFY_REPLY(gt, 1005));
        if (gt.parsed) {
            std::vector<int64_t> ids = gt.inner.value("TutorialIds", std::vector<int64_t>{});
            CHECK_EQ(ids.size(), (size_t)27);
        }
        json det = adminGetJson(http, base);
        EXPECT_EMPTY_ARR(det, "mails");
        EXPECT_EMPTY_ARR(det, "items");
        EXPECT_EMPTY_ARR(det, "characters");
        EXPECT_EMPTY_ARR(det, "equipment");
    }

    // Account_Create resets the account and rotates the session
    {
        adminPostJson(http, base + "/currency", json{{"currencyType", "Gold"}, {"amount", 77}});
        Reply cr = api(http, &s, 1000);
        CHECK(VERIFY_REPLY(cr, 1000));
        Session sNew;
        if (cr.parsed) {
            EXPECT_INT(cr.inner, "AccountId", s.accountId);
            CHECK(cr.inner.contains("SessionKey") && cr.inner["SessionKey"].is_object());
            if (cr.inner.contains("SessionKey") && cr.inner["SessionKey"].is_object()) {
                EXPECT_INT(cr.inner["SessionKey"], "AccountServerId", s.accountId);
                sNew.token = cr.inner["SessionKey"].value("MxToken", "");
                sNew.accountId = cr.inner.value("AccountId", 0LL);
            }
            CHECK(!sNew.token.empty() && sNew.token != s.token);
        }
        Reply oldCall = api(http, &s, 1003);
        CHECK(VERIFY_ERROR(oldCall, 3));
        Reply newCall = api(http, &sNew, 1003);
        CHECK(VERIFY_REPLY(newCall, 1003));
        if (newCall.parsed && newCall.inner.contains("AccountCurrencyDB") && newCall.inner["AccountCurrencyDB"].is_object()) {
            EXPECT_INT(newCall.inner["AccountCurrencyDB"]["CurrencyDict"], "Gold", 0);
        }
        s = sNew;
    }

    // Account_InvalidateToken
    {
        Reply inv = api(http, &s, 1018);
        CHECK(VERIFY_REPLY(inv, 1018));
        Reply after = api(http, &s, 1003);
        CHECK(VERIFY_ERROR(after, 3));
        Session s2 = createSession(http, 800006, "re-login");
        CHECK_EQ(s2.accountId, s.accountId);
        Reply ok = api(http, &s2, 1003);
        CHECK(VERIFY_REPLY(ok, 1003));
        s = s2;
    }

    // admin revoke-session
    {
        Session s3 = createSession(http, 800006, "to-revoke");
        std::string base3 = "/api/admin/accounts/" + std::to_string(s3.accountId);
        json rv = adminPostJson(http, base3 + "/revoke-session", json::object());
        EXPECT_BOOL(rv, "ok", true);
        Reply r = api(http, &s3, 1003);
        CHECK(VERIFY_ERROR(r, 3));
    }

    // admin reset
    {
        Session s4 = createSession(http, 800006, "admin-reset");
        std::string base4 = "/api/admin/accounts/" + std::to_string(s4.accountId);
        adminPostJson(http, base4 + "/currency", json{{"currencyType", "GemPaid"}, {"amount", 999}});
        adminPostJson(http, base4 + "/mail", json{{"comment", "temp"}});
        json rr = adminPostJson(http, base4 + "/reset", json::object());
        EXPECT_BOOL(rr, "ok", true);
        Reply cs = api(http, &s4, 1003);
        CHECK(VERIFY_REPLY(cs, 1003));
        if (cs.parsed && cs.inner.contains("AccountCurrencyDB") && cs.inner["AccountCurrencyDB"].is_object()) {
            EXPECT_INT(cs.inner["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", 0);
        }
        json det = adminGetJson(http, base4);
        EXPECT_EMPTY_ARR(det, "mails");
        s = s4;
    }

    // admin key auth
    {
        app.config().adminKey = "unit-secret";
        json noKey = adminGetJson(http, "/api/admin/status", 401);
        EXPECT_BOOL(noKey, "ok", false);
        if (noKey.contains("error") && noKey["error"].is_string()) {
            CHECK(noKey["error"].get<std::string>().find("X-Admin-Key") != std::string::npos);
        }
        json wrongKey = adminGetJson(http, "/api/admin/status", 403, "wrong-key");
        EXPECT_BOOL(wrongKey, "ok", false);
        json goodKey = adminGetJson(http, "/api/admin/status", 200, "unit-secret");
        EXPECT_BOOL(goodKey, "ok", true);

        std::string base5 = "/api/admin/accounts/" + std::to_string(s.accountId);
        adminPostJson(http, base5 + "/currency", json{{"currencyType", "Gold"}, {"amount", 5}}, 401, "");
        adminPostJson(http, base5 + "/currency", json{{"currencyType", "Gold"}, {"amount", 5}}, 403, "wrong");
        json okCur = adminPostJson(http, base5 + "/currency", json{{"currencyType", "Gold"}, {"amount", 5}}, 200, "unit-secret");
        EXPECT_BOOL(okCur, "ok", true);
        if (okCur.contains("accountCurrencyDB") && okCur["accountCurrencyDB"].is_object()) {
            EXPECT_INT(okCur["accountCurrencyDB"]["CurrencyDict"], "Gold", 5);
        }
        Reply gw = api(http, &s, 1003);
        CHECK(VERIFY_REPLY(gw, 1003));
        app.config().adminKey = "";
        json back = adminGetJson(http, "/api/admin/status");
        EXPECT_BOOL(back, "ok", true);
    }

    // nonexistent accounts on admin routes
    {
        const char* ghostBase = "/api/admin/accounts/99999999";
        adminGetJson(http, ghostBase, 404);
        adminPostJson(http, std::string(ghostBase) + "/mail", json::object(), 404);
        adminPostJson(http, std::string(ghostBase) + "/currency", json::object(), 404);
        adminPostJson(http, std::string(ghostBase) + "/items", json{{"uniqueId", 1}}, 404);
        adminPostJson(http, std::string(ghostBase) + "/flags", json{{"flags", 1}}, 404);
        adminPostJson(http, std::string(ghostBase) + "/revoke-session", json::object(), 404);
        adminPostJson(http, std::string(ghostBase) + "/reset", json::object(), 404);
        adminDeleteJson(http, std::string(ghostBase) + "/mails/1", 404);
        std::string base6 = "/api/admin/accounts/" + std::to_string(s.accountId);
        json del = adminDeleteJson(http, base6 + "/mails/99999999");
        EXPECT_BOOL(del, "ok", true);
    }
}

// ---------------------------------------------------------------------------
// Integration: smoke coverage of the remaining simple protocol handlers
// ---------------------------------------------------------------------------

void testSmokeSimpleProtocols(httplib::Client& http, App& app) {
    Session s = createSession(http, 800007, "smoke-token");
    if (s.accountId == 0) return;

    const std::vector<int> simple = {
        2, 4, 1003, 1013, 1015, 1016, 1017, 1020, 1021, 1024, 1025,
        2000, 3000, 4000, 5000, 6000, 10006, 12000, 15000, 15002, 16000,
        17018, 19000, 20000, 21000, 22001, 27002, 28001, 29005, 30041, 33000,
        36000, 36001, 39006, 44000, 45000, 46000, 46001, 46004, 47000, 49000, 49004, 53000,
    };
    for (int proto : simple) {
        Reply r = api(http, &s, proto);
        if (VERIFY_REPLY(r, proto)) {
            CHECK_MSG(r.inner.contains("ServerTimeTicks"), protocolName(proto).c_str());
            CHECK_MSG(!r.inner.contains("ServerNotification"), protocolName(proto).c_str());
        }
    }

    {
        Reply r = api(http, &s, 15000);
        if (VERIFY_REPLY(r, 15000)) {
            CHECK(r.inner.contains("ConditionContents") && r.inner["ConditionContents"].is_array());
            if (r.inner.contains("ConditionContents") && r.inner["ConditionContents"].is_array()) {
                std::vector<int> vals = r.inner["ConditionContents"].get<std::vector<int>>();
                CHECK(vals == staticOpenConditionValues());
            }
        }
    }
    {
        json cond{{"Content", 5}, {"Value", 1}};
        Reply r = api(http, &s, 15001, json{{"ConditionDB", cond}});
        if (VERIFY_REPLY(r, 15001)) {
            CHECK(r.inner.contains("ConditionDBs") && r.inner["ConditionDBs"].is_array() && r.inner["ConditionDBs"].size() == 1);
            if (r.inner.contains("ConditionDBs") && r.inner["ConditionDBs"].is_array() && r.inner["ConditionDBs"].size() == 1) {
                CHECK_EQ(r.inner["ConditionDBs"][0].dump(), cond.dump());
            }
        }
        Reply r2 = api(http, &s, 15001);
        if (VERIFY_REPLY(r2, 15001)) EXPECT_EMPTY_ARR(r2.inner, "ConditionDBs");
    }
    {
        Reply r = api(http, &s, 15002);
        if (VERIFY_REPLY(r, 15002)) {
            EXPECT_EMPTY_OBJ(r.inner, "ConquestTiles");
            EXPECT_EMPTY_OBJ(r.inner, "WorldRaidLocalBossDBs");
        }
    }
    {
        Reply r = api(http, &s, 16000);
        if (VERIFY_REPLY(r, 16000)) EXPECT_EMPTY_ARR(r.inner, "ToastDBs");
    }
    {
        Reply r = api(http, &s, 17018);
        if (VERIFY_REPLY(r, 17018)) EXPECT_INT(r.inner, "SeasonType", 1);
        Reply r2 = api(http, &s, 45000);
        if (VERIFY_REPLY(r2, 45000)) EXPECT_INT(r2.inner, "SeasonType", 1);
    }
    {
        Reply r = api(http, &s, 19000);
        if (VERIFY_REPLY(r, 19000)) {
            EXPECT_EMPTY_ARR(r.inner, "ScenarioHistoryDBs");
            EXPECT_EMPTY_ARR(r.inner, "ScenarioHistoryIds");
            EXPECT_EMPTY_ARR(r.inner, "ScenarioGroupHistoryDBs");
        }
    }
    {
        Reply r = api(http, &s, 22001);
        if (VERIFY_REPLY(r, 22001) && r.inner.contains("ArenaPlayerInfoDB") && r.inner["ArenaPlayerInfoDB"].is_object()) {
            const json& ai = r.inner["ArenaPlayerInfoDB"];
            EXPECT_INT(ai, "CurrentSeasonId", 1);
            EXPECT_INT(ai, "PlayerGroupId", 1);
            EXPECT_INT(ai, "CurrentRank", 1);
            for (const char* k : {"TimeRewardLastUpdateTime", "BattleEnterActiveTime", "DailyRewardActiveTime"}) {
                CHECK(ai.contains(k) && ai[k].is_string() && ai[k].get<std::string>().size() == 19);
            }
        }
    }
    {
        Reply r = api(http, &s, 28001);
        if (VERIFY_REPLY(r, 28001) && r.inner.contains("AccountClanMemberDB") && r.inner["AccountClanMemberDB"].is_object()) {
            EXPECT_INT(r.inner["AccountClanMemberDB"], "AccountId", s.accountId);
        }
    }
    {
        Reply r = api(http, &s, 29005);
        if (VERIFY_REPLY(r, 29005)) {
            for (const char* k : {"CountList", "OrderList", "MonthlyProductList", "ProductMonthlyIdInMailList", "GachaTicketItemIdList",
                                  "BlockedProductDBs", "BattlePassProductList", "BattlePassIdInMailList", "DailyRecordIdInMailList"}) {
                EXPECT_EMPTY_ARR(r.inner, k);
            }
        }
    }
    {
        Reply r = api(http, &s, 33000);
        if (VERIFY_REPLY(r, 33000)) {
            EXPECT_EMPTY_ARR(r.inner, "MomoTalkOutLineDBs");
            EXPECT_EMPTY_OBJ(r.inner, "FavorScheduleRecords");
        }
    }
    {
        Reply r = api(http, &s, 36001);
        if (VERIFY_REPLY(r, 36001)) {
            EXPECT_EMPTY_OBJ(r.inner, "Reddots");
            CHECK(!r.inner.contains("EventContentUnlockCGDBs"));
        }
    }
    {
        Reply r = api(http, &s, 46000);
        if (VERIFY_REPLY(r, 46000) && r.inner.contains("AccountAttachmentDB") && r.inner["AccountAttachmentDB"].is_object()) {
            EXPECT_INT(r.inner["AccountAttachmentDB"], "AccountId", s.accountId);
        }
        Reply r2 = api(http, &s, 46001);
        if (VERIFY_REPLY(r2, 46001)) EXPECT_EMPTY_ARR(r2.inner, "EmblemDBs");
        Reply r3 = api(http, &s, 46004);
        if (VERIFY_REPLY(r3, 46004)) EXPECT_EMPTY_ARR(r3.inner, "StudentFrameDBs");
    }
    {
        Reply r = api(http, &s, 49000);
        if (VERIFY_REPLY(r, 49000)) {
            EXPECT_EMPTY_ARR(r.inner, "MultiFloorRaidDBs");
            CHECK(r.inner.contains("ServerTimeTicks") && r.inner["ServerTimeTicks"].get<int64_t>() > 0);
        }
    }
    {
        Reply r = api(http, &s, 1020);
        if (VERIFY_REPLY(r, 1020)) EXPECT_BOOL(r.inner, "CheckAdultAgree", true);
        Reply r2 = api(http, &s, 1015);
        if (VERIFY_REPLY(r2, 1015)) EXPECT_INT(r2.inner, "ResultState", 1);
        Reply r3 = api(http, &s, 1024);
        if (VERIFY_REPLY(r3, 1024)) EXPECT_EMPTY_ARR(r3.inner, "AccountLevelRewardIds");
        Reply r4 = api(http, &s, 1025);
        if (VERIFY_REPLY(r4, 1025)) {
            EXPECT_EMPTY_ARR(r4.inner, "ReceivedAccountLevelRewardIds");
            CHECK(r4.inner.contains("ParcelResultDB") && r4.inner["ParcelResultDB"].is_object());
        }
    }
    {
        json opt{{"LobbyMode", 2}, {"BGM", true}};
        Reply r = api(http, &s, 53000, json{{"OptionDB", opt}});
        if (VERIFY_REPLY(r, 53000)) {
            auto acc = app.storage().accountById(s.accountId);
            CHECK(acc.has_value());
            if (acc && acc->optionJson) {
                json saved = json::parse(*acc->optionJson, nullptr, false);
                CHECK(saved == opt);
            } else {
                reportFail("Option_Save did not persist optionJson", __FILE__, __LINE__);
            }
        }
    }
    {
        json req;
        req["Protocol"] = "OpenCondition_List";
        req["SessionKey"] = json{{"AccountServerId", s.accountId}, {"MxToken", s.token}};
        Reply r = sendRequest(http, req);
        CHECK(VERIFY_REPLY(r, 15000));
    }
}

// ---------------------------------------------------------------------------
// Integration: concurrent requests for the same account
// ---------------------------------------------------------------------------

void testConcurrency(int port, const Session& s) {
    if (s.accountId == 0) return;
    std::atomic<int> okCount{0};
    std::atomic<int> failCount{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([port, &s, &okCount, &failCount]() {
            httplib::Client c("127.0.0.1", port);
            c.set_read_timeout(20, 0);
            c.set_write_timeout(20, 0);
            for (int i = 0; i < 5; ++i) {
                Reply r = api(c, &s, 1003);
                bool good = r.parsed && r.outerProtocol == "Account_CurrencySync" && r.inner.is_object() && r.inner.value("Protocol", 0) == 1003;
                if (good) ++okCount;
                else ++failCount;
            }
        });
    }
    for (auto& t : threads) t.join();
    CHECK_EQ(okCount.load(), 20);
    CHECK_EQ(failCount.load(), 0);
}

// ---------------------------------------------------------------------------
// Integration: persistence across restart
// ---------------------------------------------------------------------------

struct PersistState {
    int64_t accountId = 0;
    std::string token;
    Bytes aesKey;
    Bytes aesIv;
    int64_t gemPaid = 0;
};

void preparePersistence(httplib::Client& http, App& app, PersistState& p) {
    (void)app;
    Session s = createSession(http, 800009, "persist-token");
    if (s.accountId == 0) return;
    p.accountId = s.accountId;
    p.token = s.token;
    p.aesKey = randomBytes(32);
    p.aesIv = randomBytes(16);
    p.gemPaid = 777;
    {
        json req{{"Protocol", 50001}, {"ClientGeneratedKey", base64Encode(p.aesKey)}, {"ClientGeneratedIV", base64Encode(p.aesIv)}};
        Reply r = sendRequest(http, req);
        CHECK(VERIFY_REPLY(r, 50001));
    }
    {
        std::string base = "/api/admin/accounts/" + std::to_string(s.accountId) + "/currency";
        json r = adminPostJson(http, base, json{{"currencyType", "GemPaid"}, {"amount", p.gemPaid}});
        EXPECT_BOOL(r, "ok", true);
    }
    {
        Reply r = api(http, &s, 1003, json::object(), &p.aesKey, &p.aesIv);
        CHECK(VERIFY_REPLY(r, 1003));
        if (r.parsed && r.inner.contains("AccountCurrencyDB") && r.inner["AccountCurrencyDB"].is_object()) {
            EXPECT_INT(r.inner["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", p.gemPaid);
        }
    }
}

void testPersistence(httplib::Client& http, App& app, const PersistState& p) {
    Session s{p.accountId, p.token};
    Reply plain = api(http, &s, 1003);
    CHECK(VERIFY_REPLY(plain, 1003));
    if (plain.parsed && plain.inner.contains("AccountCurrencyDB") && plain.inner["AccountCurrencyDB"].is_object()) {
        EXPECT_INT(plain.inner["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", p.gemPaid);
    }
    Reply enc = api(http, &s, 1003, json::object(), &p.aesKey, &p.aesIv);
    CHECK(VERIFY_REPLY(enc, 1003));
    if (enc.parsed && enc.inner.contains("AccountCurrencyDB") && enc.inner["AccountCurrencyDB"].is_object()) {
        EXPECT_INT(enc.inner["AccountCurrencyDB"]["CurrencyDict"], "GemPaid", p.gemPaid);
    }
    json st = adminGetJson(http, "/api/admin/status");
    EXPECT_BOOL(st, "ok", true);
    auto acc = app.storage().accountById(p.accountId);
    CHECK(acc.has_value());
    if (acc) CHECK_EQ(acc->level, 1LL);
}

} // namespace

int main(int argc, char** argv) {
    (void)argc;
    std::filesystem::path exeDir = std::filesystem::absolute(argv[0]).parent_path();
    std::filesystem::path unitDir = exeDir / "test_unit";
    std::filesystem::path runDir = exeDir / "test_run";
    std::error_code ec;
    std::filesystem::remove_all(unitDir, ec);
    std::filesystem::remove_all(runDir, ec);
    std::filesystem::create_directories(unitDir, ec);
    std::filesystem::create_directories(runDir, ec);

    auto run = [](const char* name, const std::function<void()>& fn) {
        gCurrentTest = name;
        std::printf("[ RUN      ] %s\n", name);
        int before = gFailures;
        try {
            fn();
        } catch (const std::exception& e) {
            reportFail(std::string("uncaught exception: ") + e.what(), __FILE__, __LINE__);
        } catch (...) {
            reportFail("uncaught exception", __FILE__, __LINE__);
        }
        std::printf("[ %s ] %s\n", gFailures == before ? "       OK" : "  FAILED", name);
        std::fflush(stdout);
    };

    run("util_and_protocol_tables", [&]() { testUtilAndProtocol(); });
    run("crypto_local", [&]() { testCryptoLocal(unitDir); });
    run("client_patch", [&]() { testClientPatch(unitDir); });
    run("gamescale_patch", [&]() { testGamescalePatch(); });

    Config cfg;
    cfg.dataDir = runDir.generic_string();
    cfg.host = "127.0.0.1";
    cfg.port = 0;
    cfg.logRequests = false;
    cfg.sqlCipherKey = "00112233445566778899aabbccddeeff";
    cfg.sqlCipherLicense = "SQLCIPHER-LICENSE";
    cfg.applyDefaults();

    PersistState persist;
    {
        auto app = std::make_unique<App>(cfg);
        std::string err;
        bool inited = app->init(err);
        CHECK_MSG(inited, err);
        if (inited) {
            bool started = app->start(err);
            CHECK_MSG(started, err);
            if (started) {
                int port = app->boundPort();
                std::printf("test server listening on 127.0.0.1:%d\n", port);
                httplib::Client http("127.0.0.1", port);
                http.set_read_timeout(20, 0);
                http.set_write_timeout(20, 0);
                run("gateway_http_surface", [&]() { testGatewayHttpSurface(http, *app); });
                run("sdk_bootstrap_endpoints", [&]() { testSdkBootstrapEndpoints(http); });
                run("toy_endpoints", [&]() { testToyEndpoints(http, *app); });
                run("ias_endpoints", [&]() { testIasEndpoints(http); });
                run("login_chain", [&]() { testLoginChain(http, *app); });
                run("queuing_and_handshake", [&]() { testQueuingAndHandshake(http, *app); });
                run("account_lifecycle", [&]() { testAccountLifecycle(http, *app); });
                run("parcels_admin_and_content", [&]() { testParcelsAdminAndContent(http, *app); });
                run("gameplay_writes", [&]() { testGameplayWrites(http, *app); });
                run("mail_flow", [&]() { testMailFlow(http, *app); });
                run("mail_paging_and_notifications", [&]() { testMailPagingAndFlags(http, *app); });
                run("birthday_and_level_rewards", [&]() { testBirthdayAndLevelRewards(http, *app); });
                run("session_errors_reset_and_admin_auth", [&]() { testSessionErrorsResetAndAdminAuth(http, *app); });
                run("smoke_simple_protocols", [&]() { testSmokeSimpleProtocols(http, *app); });
                Session conSess = createSession(http, 800008, "concurrency-token");
                run("concurrency_same_account", [&]() { testConcurrency(port, conSess); });
                run("persistence_prepare", [&]() { preparePersistence(http, *app, persist); });
            }
        }
        app->stop();
    }

    if (persist.accountId != 0) {
        Config cfg2 = cfg;
        auto app2 = std::make_unique<App>(cfg2);
        std::string err2;
        bool inited2 = app2->init(err2);
        CHECK_MSG(inited2, err2);
        if (inited2) {
            bool started2 = app2->start(err2);
            CHECK_MSG(started2, err2);
            if (started2) {
                httplib::Client http2("127.0.0.1", app2->boundPort());
                http2.set_read_timeout(20, 0);
                http2.set_write_timeout(20, 0);
                run("persistence_across_restart", [&]() { testPersistence(http2, *app2, persist); });
            }
        }
        app2->stop();
    }

    std::printf("\n========================================\n");
    std::printf("%d checks, %d failures\n", gChecks, gFailures);
    if (!gFailedList.empty()) {
        std::printf("Failed checks:\n");
        for (const auto& f : gFailedList) std::printf("  - %s\n", f.c_str());
    }
    return gFailures == 0 ? 0 : 1;
}
