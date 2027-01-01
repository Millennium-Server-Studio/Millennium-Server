#pragma once

#include <mutex>
#include <string>
#include <vector>

#include "config.hpp"
#include "crypto.hpp"
#include "util.hpp"

namespace millennium {

class Dispatcher;

struct SessionCrypto {
    std::string encryptedKey;
    std::string signedKey;
    std::string encryptedIv;
    std::string signedIv;
    std::string encryptedSqlCipherKey;
    std::string encryptedSqlCipherLicense;
};

struct AesSession {
    Bytes key;
    Bytes iv;
    int64_t lastUsedUtcTicks = 0;
};

class AesSessionStore {
public:
    explicit AesSessionStore(std::string path);
    void load();
    void remember(const Bytes& key, const Bytes& iv);
    void touch(const Bytes& key, const Bytes& iv);
    std::vector<AesSession> candidates() const;

private:
    void upsertLocked(const Bytes& key, const Bytes& iv);
    void pruneLocked();
    void saveLocked() const;

    mutable std::mutex mutex_;
    std::string path_;
    std::vector<AesSession> sessions_; // most recently used first
};

class SessionCryptoService {
public:
    SessionCryptoService(const Config& config, RsaKey& rsa, AesSessionStore& store);
    bool build(const std::string& clientKeyText, const std::string& clientIvText, SessionCrypto& out);

private:
    Bytes sqlCipherKeyBytes() const;
    std::string sqlCipherLicense() const;

    const Config& config_;
    RsaKey& rsa_;
    AesSessionStore& store_;
};

struct ResponseCrypto {
    bool hasAes = false;
    Bytes key;
    Bytes iv;
};

struct GatewayDecoded {
    json envelope;
    std::string plaintext;
    ResponseCrypto crypto;
};

class Gateway {
public:
    Gateway(const Config& config, RsaKey& rsa, AesSessionStore& aes, Dispatcher& dispatcher);

    // Returns false on a malformed mx container (errorCode carries a protocol error code).
    bool decodeMx(const Bytes& mx, GatewayDecoded& out, int& errorCode);
    // Full gateway pipeline: decode, dispatch, wrap, optionally AES-encrypt the envelope.
    std::string process(const Bytes& mx);

private:
    std::string encodeEnvelope(const ojson& envelope, const ResponseCrypto& crypto) const;
    ojson errorInner(int errorCode) const;

    const Config& config_;
    RsaKey& rsa_;
    AesSessionStore& aes_;
    Dispatcher& dispatcher_;
};

} // namespace millennium
