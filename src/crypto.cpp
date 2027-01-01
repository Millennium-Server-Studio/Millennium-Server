#include "crypto.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

namespace millennium {
namespace {

const EVP_CIPHER* cipherForKey(const Bytes& key) {
    switch (key.size()) {
        case 16: return EVP_aes_128_cbc();
        case 24: return EVP_aes_192_cbc();
        case 32: return EVP_aes_256_cbc();
        default: return nullptr;
    }
}

const EVP_MD* mdForPadding(RsaPadding padding) {
    switch (padding) {
        case RsaPadding::OaepSha1: return EVP_sha1();
        case RsaPadding::OaepSha256: return EVP_sha256();
        case RsaPadding::OaepSha384: return EVP_sha384();
        case RsaPadding::OaepSha512: return EVP_sha512();
        default: return nullptr;
    }
}

bool applyRsaPadding(EVP_PKEY_CTX* ctx, RsaPadding padding) {
    if (padding == RsaPadding::Pkcs1) {
        return EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) > 0;
    }
    const EVP_MD* md = mdForPadding(padding);
    if (!md) return false;
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) return false;
    if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) <= 0) return false;
    if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) <= 0) return false;
    return true;
}

} // namespace

RsaKey::~RsaKey() {
    if (pkey_) EVP_PKEY_free(pkey_);
}

bool RsaKey::loadOrGenerate(const std::string& pemPath, const std::string& pemInline, int bits) {
    std::string pem = pemInline;
    if (pem.empty() && !pemPath.empty()) {
        std::ifstream in(pemPath, std::ios::binary);
        if (in) {
            pem.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
    }
    if (pem.empty()) {
        if (pemPath.empty()) return false;
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
        if (!ctx) ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        if (!ctx) return false;
        EVP_PKEY* pkey = nullptr;
        bool ok = EVP_PKEY_keygen_init(ctx) > 0 &&
                  EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) > 0 &&
                  EVP_PKEY_keygen(ctx, &pkey) > 0;
        EVP_PKEY_CTX_free(ctx);
        if (!ok || !pkey) {
            if (pkey) EVP_PKEY_free(pkey);
            return false;
        }
        BIO* bio = BIO_new(BIO_s_mem());
        if (!bio) {
            EVP_PKEY_free(pkey);
            return false;
        }
        PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        std::string outPem(data, static_cast<size_t>(len));
        BIO_free(bio);
        if (pkey_) EVP_PKEY_free(pkey_);
        pkey_ = pkey;
        try {
            std::filesystem::path p(pemPath);
            if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path());
            std::ofstream out(pemPath, std::ios::binary | std::ios::trunc);
            out.write(outPem.data(), static_cast<std::streamsize>(outPem.size()));
        } catch (...) {
            // Best-effort persistence; the key stays usable in memory.
        }
        return true;
    }

    EVP_PKEY* pkey = nullptr;
    if (pem.find("BEGIN") != std::string::npos) {
        BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (bio) {
            pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);
        }
    } else {
        auto der = base64Decode(pem);
        if (der && !der->empty()) {
            const unsigned char* p = der->data();
            pkey = d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der->size()));
        }
    }
    if (!pkey) return false;
    if (pkey_) EVP_PKEY_free(pkey_);
    pkey_ = pkey;
    return true;
}

std::string RsaKey::publicPem() const {
    if (!pkey_) return "";
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) return "";
    PEM_write_bio_PUBKEY(bio, pkey_);
    char* data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string out(data, static_cast<size_t>(len));
    BIO_free(bio);
    return out;
}

std::optional<Bytes> RsaKey::signSha1Pkcs1(const Bytes& data) const {
    if (!pkey_) return std::nullopt;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) return std::nullopt;
    std::optional<Bytes> result;
    do {
        if (EVP_DigestSignInit(mdctx, nullptr, EVP_sha1(), nullptr, pkey_) <= 0) break;
        if (EVP_DigestSignUpdate(mdctx, data.data(), data.size()) <= 0) break;
        size_t len = 0;
        if (EVP_DigestSignFinal(mdctx, nullptr, &len) <= 0) break;
        Bytes sig(len);
        if (EVP_DigestSignFinal(mdctx, sig.data(), &len) <= 0) break;
        sig.resize(len);
        result = std::move(sig);
    } while (false);
    EVP_MD_CTX_free(mdctx);
    return result;
}

std::optional<Bytes> RsaKey::decrypt(const Bytes& cipher, RsaPadding padding) const {
    if (!pkey_ || cipher.empty()) return std::nullopt;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey_, nullptr);
    if (!ctx) return std::nullopt;
    std::optional<Bytes> result;
    do {
        if (EVP_PKEY_decrypt_init(ctx) <= 0) break;
        if (!applyRsaPadding(ctx, padding)) break;
        size_t outlen = 0;
        if (EVP_PKEY_decrypt(ctx, nullptr, &outlen, cipher.data(), cipher.size()) <= 0) break;
        Bytes out(outlen);
        if (EVP_PKEY_decrypt(ctx, out.data(), &outlen, cipher.data(), cipher.size()) <= 0) break;
        out.resize(outlen);
        result = std::move(out);
    } while (false);
    EVP_PKEY_CTX_free(ctx);
    return result;
}

std::optional<Bytes> RsaKey::decryptWithOrder(const Bytes& cipher, const std::vector<RsaPadding>& order) const {
    for (auto padding : order) {
        auto out = decrypt(cipher, padding);
        if (out) return out;
    }
    return std::nullopt;
}

std::optional<Bytes> RsaKey::decryptGateway(const Bytes& cipher) const {
    static const std::vector<RsaPadding> order = {
        RsaPadding::OaepSha1, RsaPadding::Pkcs1, RsaPadding::OaepSha256,
        RsaPadding::OaepSha384, RsaPadding::OaepSha512};
    return decryptWithOrder(cipher, order);
}

std::optional<Bytes> RsaKey::decryptClientMaterial(const Bytes& cipher) const {
    static const std::vector<RsaPadding> order = {
        RsaPadding::OaepSha256, RsaPadding::OaepSha1, RsaPadding::Pkcs1,
        RsaPadding::OaepSha384, RsaPadding::OaepSha512};
    return decryptWithOrder(cipher, order);
}

std::optional<Bytes> RsaKey::encryptWithPublic(const Bytes& data, RsaPadding padding) const {
    if (!pkey_ || data.empty()) return std::nullopt;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey_, nullptr);
    if (!ctx) return std::nullopt;
    std::optional<Bytes> result;
    do {
        if (EVP_PKEY_encrypt_init(ctx) <= 0) break;
        if (!applyRsaPadding(ctx, padding)) break;
        size_t outlen = 0;
        if (EVP_PKEY_encrypt(ctx, nullptr, &outlen, data.data(), data.size()) <= 0) break;
        Bytes out(outlen);
        if (EVP_PKEY_encrypt(ctx, out.data(), &outlen, data.data(), data.size()) <= 0) break;
        out.resize(outlen);
        result = std::move(out);
    } while (false);
    EVP_PKEY_CTX_free(ctx);
    return result;
}

std::optional<Bytes> aesCbcEncrypt(const Bytes& plain, const Bytes& key, const Bytes& iv) {
    const EVP_CIPHER* cipher = cipherForKey(key);
    if (!cipher || iv.size() != 16) return std::nullopt;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::nullopt;
    std::optional<Bytes> result;
    do {
        if (EVP_EncryptInit_ex(ctx, cipher, nullptr, key.data(), iv.data()) != 1) break;
        Bytes out(plain.size() + 16);
        int len = 0;
        const uint8_t dummy = 0;
        const uint8_t* in = plain.empty() ? &dummy : plain.data();
        if (EVP_EncryptUpdate(ctx, out.data(), &len, in, static_cast<int>(plain.size())) != 1) break;
        int total = len;
        if (EVP_EncryptFinal_ex(ctx, out.data() + total, &len) != 1) break;
        total += len;
        out.resize(static_cast<size_t>(total));
        result = std::move(out);
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

std::optional<Bytes> aesCbcDecrypt(const Bytes& cipher, const Bytes& key, const Bytes& iv) {
    const EVP_CIPHER* evp = cipherForKey(key);
    if (!evp || iv.size() != 16) return std::nullopt;
    if (cipher.empty() || cipher.size() % 16 != 0) return std::nullopt;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::nullopt;
    std::optional<Bytes> result;
    do {
        if (EVP_DecryptInit_ex(ctx, evp, nullptr, key.data(), iv.data()) != 1) break;
        Bytes out(cipher.size() + 16);
        int len = 0;
        if (EVP_DecryptUpdate(ctx, out.data(), &len, cipher.data(), static_cast<int>(cipher.size())) != 1) break;
        int total = len;
        if (EVP_DecryptFinal_ex(ctx, out.data() + total, &len) != 1) break;
        total += len;
        out.resize(static_cast<size_t>(total));
        result = std::move(out);
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

std::optional<Bytes> aesEcbEncrypt(const Bytes& key, const Bytes& plain) {
    const EVP_CIPHER* evp = cipherForKey(key);
    if (!evp) return std::nullopt;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::nullopt;
    std::optional<Bytes> result;
    do {
        if (EVP_EncryptInit_ex(ctx, evp, nullptr, key.data(), nullptr) != 1) break;
        EVP_CIPHER_CTX_set_padding(ctx, 1);
        Bytes out(plain.size() + 16);
        int len = 0;
        const uint8_t dummy = 0;
        const uint8_t* in = plain.empty() ? &dummy : plain.data();
        if (EVP_EncryptUpdate(ctx, out.data(), &len, in, static_cast<int>(plain.size())) != 1) break;
        int total = len;
        if (EVP_EncryptFinal_ex(ctx, out.data() + total, &len) != 1) break;
        total += len;
        out.resize(static_cast<size_t>(total));
        result = std::move(out);
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

std::optional<Bytes> aesEcbDecrypt(const Bytes& key, const Bytes& cipher) {
    const EVP_CIPHER* evp = cipherForKey(key);
    if (!evp || cipher.empty() || cipher.size() % 16 != 0) return std::nullopt;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::nullopt;
    std::optional<Bytes> result;
    do {
        if (EVP_DecryptInit_ex(ctx, evp, nullptr, key.data(), nullptr) != 1) break;
        EVP_CIPHER_CTX_set_padding(ctx, 1);
        Bytes out(cipher.size() + 16);
        int len = 0;
        if (EVP_DecryptUpdate(ctx, out.data(), &len, cipher.data(), static_cast<int>(cipher.size())) != 1) break;
        int total = len;
        if (EVP_DecryptFinal_ex(ctx, out.data() + total, &len) != 1) break;
        total += len;
        out.resize(static_cast<size_t>(total));
        result = std::move(out);
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

std::optional<Bytes> npsnAes128Key(int64_t npsn) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%019lld", static_cast<long long>(npsn));
    std::string npsnStr(buf);
    if (npsnStr.size() != 19) return std::nullopt;
    std::string keyStr = npsnStr.substr(3);    // 16 ASCII digits
    std::string plainStr = npsnStr.substr(4);  // 15 ASCII digits
    Bytes key(keyStr.begin(), keyStr.end());
    Bytes plain(plainStr.begin(), plainStr.end());
    return aesEcbEncrypt(key, plain);
}

} // namespace millennium
