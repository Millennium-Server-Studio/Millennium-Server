#include "client_patch.hpp"

#include <cstring>
#include <fstream>

#include <nlohmann/json.hpp>

namespace millennium {

namespace {

// The three fixed-size string literals the client's global-metadata.dat uses to hold
// the official Nexon gateway RSA-4096 public key, as raw bytes (hex) so the splice is
// independent of any textual representation. These are the client's own shipped bytes,
// used only as search needles to locate the three holes we overwrite.
const char* kOfficialChunkHex[3] = {
    "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494943496a414e42676b71686b6947397730424151454641414f43416738414d49494343674b43416745417a316f4f447456494e5051735449624644694c320a49496a3359714447785a3157714a57664a72706f375a71646e53494d5861567156794d30375a6775633977637a50726c75444e6f77686550384e5865387554520a70724f376a704639624f6372726974395879786635374e413572494d714f6a362f5867577a7a7074767674336f55724f514a525476456a7573514358373944730a6668686250526664507a5a554f50596134394d4d3338355a30356e644e695442392f79687850352b357a6d3754533366362f",
    "6f314e74773979586f52596d67520a382b4a59474c36547071745a486b71505470366b494a726e734c7954317752746568336f514b4a617a6530434d304455557a466971696552453863384a416f560a6a6b2f7952515571564d6f4b626470494e596c5768462b4746452f636353707151796d65704878665230616c7370796e714a774a674f444365487477756e6f350a48454f77646241384e616e4c566e4539716c7664654e6b624f4464742f5854484b4f6158782b53554d48657a5559307245587038574d696d30693949515447610a595765573235526a58495a73774b646730674c524a58595a58556746336e56637172306869346b76317067724650736a493779495468784c593055666f6d",
    "6b520a6f65367353424274515544493835732b31705a52636c38787967784f784d6646536b35524233456e74466d63662f414b614c595162584e3952786772767152530a396b6f4242456e6e72494e307a584442696f5a55444f57564265425a774179647050474b75326d6b71753342492f416c39326e6f45486336666d6b47352b516d0a623233377853683144466262514f366c786734414264737167765a736b59532b37426351506a73317a327a6674726e6573466b714437426862715855427544590a4438304238426535493438337153537938447357343538434177454141513d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d",
};

Bytes officialChunk(int i) {
    auto b = hexDecode(kOfficialChunkHex[i]);
    return b ? *b : Bytes{};
}

std::string normalizePem(std::string pem) {
    size_t pos = 0;
    while ((pos = pem.find("\r\n", pos)) != std::string::npos) {
        pem.replace(pos, 2, "\n");
        ++pos;
    }
    while (!pem.empty() && pem.back() == '\n') pem.pop_back();
    return pem;
}

// Finds all offsets of `needle` in `hay`. Used to reject ambiguous matches.
std::vector<size_t> findAll(const Bytes& hay, const Bytes& needle) {
    std::vector<size_t> out;
    if (needle.empty() || hay.size() < needle.size()) return out;
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool ok = true;
        for (size_t k = 0; k < needle.size(); ++k) {
            if (hay[i + k] != needle[k]) {
                ok = false;
                break;
            }
        }
        if (ok) out.push_back(i);
    }
    return out;
}

} // namespace

std::optional<std::array<std::string, 3>> splitGatewayKeyChunks(const std::string& normalizedPem) {
    if (normalizedPem.size() != 799) return std::nullopt;
    return std::array<std::string, 3>{
        normalizedPem.substr(0, 272),
        normalizedPem.substr(272, 272),
        normalizedPem.substr(544, 255),
    };
}

std::optional<std::array<GatewayKeyChunk, 3>> locateOfficialGatewayKey(const Bytes& data) {
    std::array<GatewayKeyChunk, 3> result{};
    for (size_t i = 0; i < 3; ++i) {
        Bytes needle = officialChunk(static_cast<int>(i));
        if (needle.empty()) return std::nullopt;
        auto hits = findAll(data, needle);
        if (hits.size() != 1) return std::nullopt;  // absent or ambiguous
        result[i].offset = hits[0];
        result[i].original = needle;
    }
    return result;
}

int patchGatewayKey(Bytes& data, const std::array<std::string, 3>& ourChunks,
                    std::array<GatewayKeyChunk, 3>& backup) {
    auto locations = locateOfficialGatewayKey(data);
    if (!locations) return 0;
    int written = 0;
    for (size_t i = 0; i < 3; ++i) {
        Bytes replacement(ourChunks[i].begin(), ourChunks[i].end());
        const auto& loc = (*locations)[i];
        if (loc.offset + replacement.size() > data.size()) return written;
        backup[i] = loc;
        bool alreadyPatched = true;
        for (size_t k = 0; k < replacement.size(); ++k) {
            if (data[loc.offset + k] != replacement[k]) {
                alreadyPatched = false;
                break;
            }
        }
        if (alreadyPatched) continue;
        for (size_t k = 0; k < replacement.size(); ++k) data[loc.offset + k] = replacement[k];
        ++written;
    }
    return written;
}

void restoreGatewayKey(Bytes& data, const std::array<GatewayKeyChunk, 3>& backup) {
    for (const auto& chunk : backup) {
        if (chunk.original.empty()) continue;
        if (chunk.offset + chunk.original.size() > data.size()) continue;
        for (size_t k = 0; k < chunk.original.size(); ++k) data[chunk.offset + k] = chunk.original[k];
    }
}

bool applyGatewayKeyFile(const std::string& metadataPath, const std::string& ourPublicPem,
                         const std::string& statePath, std::string& err) {
    std::string normalized = normalizePem(ourPublicPem);
    auto chunks = splitGatewayKeyChunks(normalized);
    if (!chunks) {
        err = "网关公钥必须是 4096 位 RSA（归一化后 799 字节）";
        return false;
    }

    std::ifstream in(metadataPath, std::ios::binary);
    if (!in) {
        err = "无法读取客户端元数据: " + metadataPath;
        return false;
    }
    Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    // 先定位官方三段 key；若找不到，检查是否已经是我们的 key（幂等），否则拒绝写入，
    // 避免把匹配不到任何 needle 的 metadata 原样写出去并谎报成功。
    auto locations = locateOfficialGatewayKey(data);
    std::array<GatewayKeyChunk, 3> backup{};
    if (!locations) {
        bool alreadyOurs = true;
        for (size_t i = 0; i < 3; ++i) {
            const std::string& rep = (*chunks)[i];
            bool found = false;
            for (size_t off = 0; off + rep.size() <= data.size(); ++off) {
                if (std::memcmp(data.data() + off, rep.data(), rep.size()) == 0) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                alreadyOurs = false;
                break;
            }
        }
        if (alreadyOurs) {
            err = "客户端元数据已包含我们的网关公钥（无需重复修补）";
            return false;
        }
        err = "在客户端元数据中找不到官方网关公钥的三段特征，客户端版本可能已变化，拒绝修改以避免损坏";
        return false;
    }
    patchGatewayKey(data, *chunks, backup);

    nlohmann::json state = nlohmann::json::object();
    state["metadataPath"] = metadataPath;
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& c : backup) {
        nlohmann::json e = nlohmann::json::object();
        e["offset"] = c.offset;
        e["original"] = base64Encode(c.original);
        arr.push_back(std::move(e));
    }
    state["chunks"] = arr;

    std::ofstream out(metadataPath, std::ios::binary | std::ios::trunc);
    if (!out) {
        err = "无法写入客户端元数据: " + metadataPath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    out.close();

    std::ofstream st(statePath, std::ios::binary | std::ios::trunc);
    if (st) st << state.dump(2);
    return true;
}

bool restoreGatewayKeyFile(const std::string& statePath, std::string& err) {
    std::ifstream in(statePath, std::ios::binary);
    if (!in) {
        err = "找不到补丁状态文件: " + statePath;
        return false;
    }
    nlohmann::json state;
    try {
        in >> state;
    } catch (...) {
        err = "补丁状态文件不是有效 JSON: " + statePath;
        return false;
    }
    in.close();

    std::string metadataPath = state.value("metadataPath", "");
    if (metadataPath.empty() || !state.contains("chunks")) {
        err = "补丁状态文件缺少必要字段";
        return false;
    }
    std::ifstream m(metadataPath, std::ios::binary);
    if (!m) {
        err = "无法读取客户端元数据: " + metadataPath;
        return false;
    }
    Bytes data((std::istreambuf_iterator<char>(m)), std::istreambuf_iterator<char>());
    m.close();

    std::array<GatewayKeyChunk, 3> backup{};
    size_t i = 0;
    for (const auto& e : state["chunks"]) {
        if (i >= 3) break;
        backup[i].offset = e.value("offset", uint64_t(0));
        auto orig = base64Decode(e.value("original", ""));
        if (orig) backup[i].original = *orig;
        ++i;
    }
    for (size_t k = 0; k < 3; ++k) {
        if (backup[k].original.empty()) {
            err = "补丁状态文件中的备份数据不完整，无法还原";
            return false;
        }
    }
    restoreGatewayKey(data, backup);

    std::ofstream out(metadataPath, std::ios::binary | std::ios::trunc);
    if (!out) {
        err = "无法写入客户端元数据: " + metadataPath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    out.close();
    return true;
}

} // namespace millennium
