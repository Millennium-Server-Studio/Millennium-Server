#include "gateway.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

#include "handlers.hpp"
#include "protocol.hpp"

namespace millennium {

namespace {

constexpr uint8_t kRequestXorKey = 0xD9;
constexpr int64_t kUnixEpochTicks = 62135596800LL;
constexpr int64_t kTicksPerSecond = 10000000LL;

Bytes toBytes(std::string_view s) { return Bytes(s.begin(), s.end()); }

bool isValidAesKey(const Bytes& b) { return b.size() == 16 || b.size() == 24 || b.size() == 32; }
bool isValidAesIv(const Bytes& b) { return b.size() == 16; }

int64_t utcNowTicks() {
    return (unixNow() + kUnixEpochTicks) * kTicksPerSecond;
}

bool tryParseJsonObject(const Bytes& data, json& parsed) {
    size_t i = 0;
    while (i < data.size() && std::isspace(static_cast<unsigned char>(data[i]))) ++i;
    if (i >= data.size() || data[i] != '{') return false;
    try {
        std::string text(data.begin() + static_cast<std::ptrdiff_t>(i), data.end());
        json v = json::parse(text);
        if (!v.is_object()) return false;
        parsed = std::move(v);
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace

AesSessionStore::AesSessionStore(std::string path) : path_(std::move(path)) {}

void AesSessionStore::load() {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions_.clear();
    std::ifstream in(path_, std::ios::binary);
    if (!in) return;
    json j;
    try {
        in >> j;
    } catch (...) {
        return;
    }
    if (!j.is_array()) return;
    int64_t now = utcNowTicks();
    for (const auto& e : j) {
        if (!e.is_object()) continue;
        if (!e.contains("Key") || !e["Key"].is_string()) continue;
        if (!e.contains("Iv") || !e["Iv"].is_string()) continue;
        auto key = base64Decode(e["Key"].get<std::string>());
        auto iv = base64Decode(e["Iv"].get<std::string>());
        if (!key || !iv || !isValidAesKey(*key) || !isValidAesIv(*iv)) continue;
        AesSession s;
        s.key = *key;
        s.iv = *iv;
        int64_t ticks = 0;
        if (e.contains("LastUsedTicks") && parseInt64(e["LastUsedTicks"], ticks)) {
            s.lastUsedUtcTicks = ticks;
        }
        sessions_.push_back(std::move(s));
    }
    std::stable_sort(sessions_.begin(), sessions_.end(), [](const AesSession& a, const AesSession& b) {
        return a.lastUsedUtcTicks > b.lastUsedUtcTicks;
    });
    if (sessions_.size() > 32) sessions_.resize(32);
    for (auto& s : sessions_) s.lastUsedUtcTicks = now;
    pruneLocked();
    saveLocked();
}

void AesSessionStore::upsertLocked(const Bytes& key, const Bytes& iv) {
    int64_t now = utcNowTicks();
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
        if (it->key == key && it->iv == iv) {
            it->lastUsedUtcTicks = now;
            AesSession moved = *it;
            sessions_.erase(it);
            sessions_.insert(sessions_.begin(), std::move(moved));
            pruneLocked();
            saveLocked();
            return;
        }
    }
    AesSession s;
    s.key = key;
    s.iv = iv;
    s.lastUsedUtcTicks = now;
    sessions_.insert(sessions_.begin(), std::move(s));
    pruneLocked();
    saveLocked();
}

void AesSessionStore::remember(const Bytes& key, const Bytes& iv) {
    std::lock_guard<std::mutex> lock(mutex_);
    upsertLocked(key, iv);
}

void AesSessionStore::touch(const Bytes& key, const Bytes& iv) {
    std::lock_guard<std::mutex> lock(mutex_);
    upsertLocked(key, iv);
}

void AesSessionStore::pruneLocked() {
    int64_t nowUnix = utcNowTicks() / kTicksPerSecond - kUnixEpochTicks;
    sessions_.erase(std::remove_if(sessions_.begin(), sessions_.end(),
                                   [&](const AesSession& s) {
                                       int64_t usedUnix = s.lastUsedUtcTicks / kTicksPerSecond - kUnixEpochTicks;
                                       return usedUnix < nowUnix - 1800;
                                   }),
                    sessions_.end());
    if (sessions_.size() > 32) sessions_.resize(32);
}

void AesSessionStore::saveLocked() const {
    json arr = json::array();
    for (const auto& s : sessions_) {
        json o = json::object();
        o["Key"] = base64Encode(s.key);
        o["Iv"] = base64Encode(s.iv);
        o["LastUsedTicks"] = s.lastUsedUtcTicks;
        arr.push_back(std::move(o));
    }
    std::ofstream out(path_, std::ios::binary | std::ios::trunc);
    if (out) out << arr.dump(2);
}

std::vector<AesSession> AesSessionStore::candidates() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sessions_;
}

SessionCryptoService::SessionCryptoService(const Config& config, RsaKey& rsa, AesSessionStore& store)
    : config_(config), rsa_(rsa), store_(store) {}

Bytes SessionCryptoService::sqlCipherKeyBytes() const {
    std::string s = trimCopy(config_.sqlCipherKey);
    if (s.empty()) return {};
    if (s.size() >= 3 && (s[0] == 'x' || s[0] == 'X') && s[1] == '\'' && s[s.size() - 1] == '\'') {
        s = s.substr(2, s.size() - 3);
    } else if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s = s.substr(2);
    }
    if (!s.empty() && s.size() % 2 == 0) {
        auto hex = hexDecode(s);
        if (hex) return *hex;
    }
    if (!s.empty()) {
        auto b = base64Decode(s);
        if (b && !b->empty()) return *b;
    }
    return toBytes(s);
}

std::string SessionCryptoService::sqlCipherLicense() const { return config_.sqlCipherLicense; }

bool SessionCryptoService::build(const std::string& clientKeyText, const std::string& clientIvText, SessionCrypto& out) {
    std::string keyText = trimCopy(clientKeyText);
    std::string ivText = trimCopy(clientIvText);
    if (keyText.empty() || ivText.empty()) return false;

    // Queuing_GetCryptoKeys sends the AES key/IV as raw bytes; Account_CheckNexon /
    // Queuing_GetAuthTicket instead RSA-encrypt them with the gateway public key.
    auto decodeMaterial = [&](const std::string& text, bool key, Bytes& target) -> bool {
        auto raw = base64Decode(text);
        if (!raw) return false;
        auto valid = [key](const Bytes& b) { return key ? isValidAesKey(b) : isValidAesIv(b); };
        if (valid(*raw)) {
            target = *raw;
            return true;
        }
        auto decrypted = rsa_.decryptClientMaterial(*raw);
        if (decrypted && valid(*decrypted)) {
            target = *decrypted;
            return true;
        }
        return false;
    };
    Bytes key, iv;
    if (!decodeMaterial(keyText, true, key)) return false;
    if (!decodeMaterial(ivText, false, iv)) return false;

    Bytes serverKey = randomBytes(16);
    Bytes serverIv = randomBytes(16);

    store_.remember(key, iv);

    auto buildHalf = [&](const Bytes& serverMaterial, std::string& encOut, std::string& sigOut) -> bool {
        std::string b64 = base64Encode(serverMaterial);
        Bytes plain = toBytes(b64);
        auto enc = aesCbcEncrypt(plain, key, iv);
        if (!enc) return false;
        auto sig = rsa_.signSha1Pkcs1(*enc);
        if (!sig) return false;
        encOut = base64Encode(*enc);
        sigOut = base64Encode(*sig);
        return true;
    };

    if (!buildHalf(serverKey, out.encryptedKey, out.signedKey)) return false;
    if (!buildHalf(serverIv, out.encryptedIv, out.signedIv)) return false;

    std::string keyB64 = base64Encode(sqlCipherKeyBytes());
    auto encSqlKey = aesCbcEncrypt(toBytes(keyB64), key, iv);
    if (!encSqlKey) return false;
    auto encSqlLicense = aesCbcEncrypt(toBytes(sqlCipherLicense()), key, iv);
    if (!encSqlLicense) return false;
    out.encryptedSqlCipherKey = base64Encode(*encSqlKey);
    out.encryptedSqlCipherLicense = base64Encode(*encSqlLicense);
    return true;
}

Gateway::Gateway(const Config& config, RsaKey& rsa, AesSessionStore& aes, Dispatcher& dispatcher)
    : config_(config), rsa_(rsa), aes_(aes), dispatcher_(dispatcher) {}

bool Gateway::decodeMx(const Bytes& mx, GatewayDecoded& out, int& errorCode) {
    errorCode = kErrServerFailedToHandleRequest;
    // PacketCryptManager.EncryptRequest layout:
    // [crc 4B][typeConversion 4B][keyLen 1B][ivLen 1B][headerKey][headerIv][payload]
    if (mx.size() < 14) return false;
    size_t keyLen = mx[8];
    size_t ivLen = mx[9];
    size_t headerLen = 10 + keyLen + ivLen;
    if (mx.size() < headerLen + 4) return false;

    Bytes headerKey(mx.begin() + 10, mx.begin() + 10 + static_cast<std::ptrdiff_t>(keyLen));
    Bytes headerIv(mx.begin() + 10 + static_cast<std::ptrdiff_t>(keyLen), mx.begin() + static_cast<std::ptrdiff_t>(headerLen));
    Bytes raw(mx.begin() + static_cast<std::ptrdiff_t>(headerLen), mx.end());
    bool headerKeyOk = isValidAesKey(headerKey);
    bool headerIvOk = isValidAesIv(headerIv);

    std::vector<Bytes> candidates;
    Bytes xored = xorBytes(raw, kRequestXorKey);
    if (xored.size() > 4) {
        auto plain = gzipDecompress(Bytes(xored.begin() + 4, xored.end()));
        if (plain) candidates.push_back(std::move(*plain));
    }
    {
        Bytes rest(raw.begin() + 4, raw.end());
        Bytes unmasked = xorBytes(rest, kRequestXorKey);
        auto plain = gzipDecompress(unmasked);
        if (plain) candidates.push_back(std::move(*plain));
    }
    {
        auto plain = gzipDecompress(xored);
        if (plain) candidates.push_back(std::move(*plain));
    }

    for (const auto& cand : candidates) {
        json parsed;
        if (tryParseJsonObject(cand, parsed)) {
            out.envelope = std::move(parsed);
            out.plaintext.assign(cand.begin(), cand.end());
            out.crypto = ResponseCrypto{};
            if (headerKeyOk && headerIvOk) {
                out.crypto.hasAes = true;
                out.crypto.key = headerKey;
                out.crypto.iv = headerIv;
            }
            return true;
        }
        if (headerKeyOk && headerIvOk) {
            auto dec = aesCbcDecrypt(cand, headerKey, headerIv);
            if (dec && tryParseJsonObject(*dec, parsed)) {
                out.envelope = std::move(parsed);
                out.plaintext.assign(dec->begin(), dec->end());
                out.crypto.hasAes = true;
                out.crypto.key = headerKey;
                out.crypto.iv = headerIv;
                aes_.touch(headerKey, headerIv);
                return true;
            }
        }
        for (const auto& sess : aes_.candidates()) {
            auto dec = aesCbcDecrypt(cand, sess.key, sess.iv);
            if (dec && tryParseJsonObject(*dec, parsed)) {
                out.envelope = std::move(parsed);
                out.plaintext.assign(dec->begin(), dec->end());
                out.crypto.hasAes = true;
                out.crypto.key = sess.key;
                out.crypto.iv = sess.iv;
                aes_.touch(sess.key, sess.iv);
                return true;
            }
        }
        auto rsa = rsa_.decryptGateway(cand);
        if (rsa && tryParseJsonObject(*rsa, parsed)) {
            out.envelope = std::move(parsed);
            out.plaintext.assign(rsa->begin(), rsa->end());
            out.crypto = ResponseCrypto{};
            return true;
        }
    }
    return false;
}

ojson Gateway::errorInner(int errorCode) const {
    ojson j = ojson::object();
    j["Protocol"] = kProtocolError;
    const char* reason = "Failed to handle request";
    switch (errorCode) {
        case kErrInvalidSession: reason = "Invalid session"; break;
        case kErrInvalidToken: reason = "Invalid token"; break;
        case kErrEnterTicketInvalid: reason = "Invalid enter ticket"; break;
        case kErrAccountNotFound: reason = "Account not found"; break;
        default: break;
    }
    j["Reason"] = reason;
    if (errorCode != 0) j["ErrorCode"] = errorCode;
    int64_t ticks = unixToNetTicks(unixNow());
    if (ticks != 0) j["ServerTimeTicks"] = ticks;
    return j;
}

std::string Gateway::encodeEnvelope(const ojson& envelope, const ResponseCrypto& crypto) const {
    std::string text = envelope.dump();
    if (!crypto.hasAes || !isValidAesKey(crypto.key) || !isValidAesIv(crypto.iv)) return text;
    auto enc = aesCbcEncrypt(toBytes(text), crypto.key, crypto.iv);
    if (!enc) return text;
    return base64Encode(*enc);
}

std::string Gateway::process(const Bytes& mx) {
    GatewayDecoded dec;
    int decodeErr = 0;
    if (!decodeMx(mx, dec, decodeErr)) {
        ojson env = ojson::object();
        env["protocol"] = "Error";
        env["packet"] = errorInner(decodeErr ? decodeErr : kErrServerFailedToHandleRequest).dump();
        return encodeEnvelope(env, ResponseCrypto{});
    }

    ResponseCrypto crypto = dec.crypto;
    auto fail = [&](int code) {
        ojson env = ojson::object();
        env["protocol"] = "Error";
        env["packet"] = errorInner(code).dump();
        return encodeEnvelope(env, crypto);
    };

    if (!dec.envelope.is_object()) return fail(kErrServerFailedToHandleRequest);
    // The official client sends a flat request object ({"Protocol":1002,"SessionKey":{...},...}).
    // Also accept the nested {protocol, packet} shape used by some third-party tooling.
    json request;
    if (dec.envelope.contains("Protocol") || dec.envelope.contains("protocol")) {
        request = dec.envelope;
    } else if (dec.envelope.contains("packet")) {
        const auto& p = dec.envelope["packet"];
        if (p.is_string()) {
            try {
                request = json::parse(p.get<std::string>());
            } catch (...) {
                return fail(kErrServerFailedToHandleRequest);
            }
        } else if (p.is_object()) {
            request = p;
        } else {
            return fail(kErrServerFailedToHandleRequest);
        }
        if (!request.is_object()) return fail(kErrServerFailedToHandleRequest);
    } else {
        return fail(kErrServerFailedToHandleRequest);
    }
    const json* protoVal = nullptr;
    if (request.contains("Protocol")) protoVal = &request["Protocol"];
    else if (request.contains("protocol")) protoVal = &request["protocol"];
    if (!protoVal) return fail(kErrServerFailedToHandleRequest);
    auto protocolOpt = parseProtocolId(*protoVal);
    if (!protocolOpt) return fail(kErrServerFailedToHandleRequest);
    int protocol = *protocolOpt;

    std::string outerName = protocolName(protocol);
    bool glAlias = false;
    if (protocol == 50001) {
        bool hasClientMaterial = request.contains("ClientGeneratedKey") || request.contains("ClientGeneratedIV");
        bool hasNp = request.contains("NpSN") || request.contains("NpToken") || request.contains("Npacode");
        if (!hasClientMaterial && hasNp) {
            protocol = 50000;
            outerName = "Queuing_GetTicketGL";
            glAlias = true;
        }
    }
    if (outerName.empty()) return fail(kErrServerFailedToHandleRequest);

    {
        // Append the decoded request plaintext to the data dir for offline analysis.
        std::ofstream gl(config_.dataDir + "/gateway_log.txt", std::ios::binary | std::ios::app);
        if (gl) {
            gl << "REQ[" << protocol << "/" << outerName << "]: " << request.dump() << "\n";
        }
    }

    HandlerResult hr = dispatcher_.handle(protocol, request, glAlias);
    if (!hr.ok) return fail(hr.errorCode != 0 ? hr.errorCode : kErrServerFailedToHandleRequest);

    ojson env = ojson::object();
    env["protocol"] = outerName;
    env["packet"] = hr.response.dump();
    return encodeEnvelope(env, crypto);
}

} // namespace millennium
