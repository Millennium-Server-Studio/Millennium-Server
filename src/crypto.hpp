#pragma once

#include <optional>
#include <string>

#include <openssl/evp.h>

#include "util.hpp"

namespace millennium {

enum class RsaPadding {
    OaepSha1,
    Pkcs1,
    OaepSha256,
    OaepSha384,
    OaepSha512,
};

class RsaKey {
public:
    RsaKey() = default;
    ~RsaKey();
    RsaKey(const RsaKey&) = delete;
    RsaKey& operator=(const RsaKey&) = delete;

    bool loadOrGenerate(const std::string& pemPath, const std::string& pemInline, int bits = 2048);
    bool valid() const { return pkey_ != nullptr; }
    std::string publicPem() const;

    std::optional<Bytes> signSha1Pkcs1(const Bytes& data) const;
    std::optional<Bytes> decrypt(const Bytes& cipher, RsaPadding padding) const;
    std::optional<Bytes> decryptWithOrder(const Bytes& cipher, const std::vector<RsaPadding>& order) const;
    std::optional<Bytes> decryptGateway(const Bytes& cipher) const;
    std::optional<Bytes> decryptClientMaterial(const Bytes& cipher) const;
    std::optional<Bytes> encryptWithPublic(const Bytes& data, RsaPadding padding) const;

private:
    EVP_PKEY* pkey_ = nullptr;
};

std::optional<Bytes> aesCbcEncrypt(const Bytes& plain, const Bytes& key, const Bytes& iv);
std::optional<Bytes> aesCbcDecrypt(const Bytes& cipher, const Bytes& key, const Bytes& iv);

// AES-128/192/256 in ECB mode with PKCS7 padding (used by the toy-SDK pre-gateway
// and NPSN transport). The key length selects the AES variant.
std::optional<Bytes> aesEcbEncrypt(const Bytes& key, const Bytes& plain);
std::optional<Bytes> aesEcbDecrypt(const Bytes& key, const Bytes& cipher);

// Derives the toy-SDK NPSN AES-128 key from a 19-digit account GUID, mirroring the
// client's key derivation: zero-pad the GUID to 19 digits, take digits 3..18 as the
// ASCII key and digits 4..18 as the plaintext, then AES-128-ECB/PKCS7.
std::optional<Bytes> npsnAes128Key(int64_t npsn);

} // namespace millennium
