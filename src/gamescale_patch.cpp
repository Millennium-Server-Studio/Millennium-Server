#include "gamescale_patch.hpp"

#include <cstring>
#include <fstream>
#include <sstream>

#include <nlohmann/json.hpp>

namespace millennium {

namespace {

// 在 hay 中查找 needle 的所有出现位置。
std::vector<size_t> findAllBytes(const Bytes& hay, const Bytes& needle) {
    std::vector<size_t> out;
    if (needle.empty() || hay.size() < needle.size()) return out;
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        if (std::memcmp(hay.data() + i, needle.data(), needle.size()) == 0) out.push_back(i);
    }
    return out;
}

std::string trimTrailingSlash(std::string s) {
    while (!s.empty() && (s.back() == '/' )) s.pop_back();
    return s;
}

} // namespace

std::vector<GamescalePatchTarget> gamescalePatchTargets(const std::string& host, int port) {
    std::ostringstream loop;
    loop << "http://" << host << ":" << port;
    const std::string lb = trimTrailingSlash(loop.str());

    // needle 为 DLL 中出现的完整 base URL；replacement 为对应 loopback，长度必须 <= needle。
    std::vector<GamescalePatchTarget> t = {
        {"https://public.api.nexon.com/ias/live/public", lb + "/ias/live/public"},
        {"https://public.api.nexon.com/incart/live/public", lb + "/incart/live/public"},
        {"https://public.api.nexon.com/toy-push/live", lb + "/toy-push/live"},
        {"https://public.api.nexon.com/sdk-api/user-meta", lb + "/sdk-api/user-meta"},
        {"https://public.api.nexon.com/stamp/live", lb + "/stamp/live"},
        {"https://public.api.nexon.com/ims", lb + "/ims"},
        {"https://public.api.nexon.com/toy", lb + "/toy"},
        {"https://public.api.nexon.com/toy/v2", lb + "/toy/v2"},
        {"https://public.api.nexon.com/sdk-api", lb + "/sdk-api"},
        {"https://public.api.nexon.com", lb},
        {"https://signin.nexon.com", lb},
        {"https://platform.gamescale.nexon.com/pcc/gid", lb + "/pcc/gid"},
    };

    // 过滤掉 replacement 比 needle 长的条目（无法原地写入）。
    std::vector<GamescalePatchTarget> ok;
    for (auto& e : t) {
        if (e.replacement.size() <= e.needle.size()) ok.push_back(e);
    }
    return ok;
}

std::vector<GamescalePatchEntry> applyGamescalePatches(Bytes& data,
                                                       const std::vector<GamescalePatchTarget>& targets) {
    std::vector<GamescalePatchEntry> applied;
    for (const auto& tg : targets) {
        // 匹配 needle + null 终止符，避免命中更长串的前缀。
        Bytes needle(tg.needle.begin(), tg.needle.end());
        needle.push_back(0);
        auto hits = findAllBytes(data, needle);
        if (hits.size() != 1) continue;  // 缺失或歧义，跳过（fail-safe）

        size_t off = hits[0];
        size_t slot = needle.size();  // 含 null 的原长度
        Bytes original(data.begin() + off, data.begin() + off + slot);

        Bytes patched;
        patched.insert(patched.end(), tg.replacement.begin(), tg.replacement.end());
        while (patched.size() < slot) patched.push_back(0);  // null 填充

        for (size_t k = 0; k < slot; ++k) data[off + k] = patched[k];

        GamescalePatchEntry e;
        e.offset = off;
        e.original = std::move(original);
        e.patched = std::move(patched);
        e.name = tg.needle;
        applied.push_back(std::move(e));
    }
    return applied;
}

void restoreGamescalePatches(Bytes& data, const std::vector<GamescalePatchEntry>& entries) {
    for (const auto& e : entries) {
        if (e.original.empty()) continue;
        if (e.offset + e.original.size() > data.size()) continue;
        for (size_t k = 0; k < e.original.size(); ++k) data[e.offset + k] = e.original[k];
    }
}

bool applyGamescaleFile(const std::string& dllPath, const std::string& host, int port,
                        const std::string& statePath, std::string& err, int& patchedCount) {
    patchedCount = 0;
    std::ifstream in(dllPath, std::ios::binary);
    if (!in) { err = "无法读取 gamescale.core.dll: " + dllPath; return false; }
    Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    auto targets = gamescalePatchTargets(host, port);
    auto entries = applyGamescalePatches(data, targets);
    if (entries.empty()) {
        err = "在 gamescale.core.dll 中未找到任何可补丁的 base URL（客户端版本可能不同）";
        return false;
    }

    nlohmann::json state = nlohmann::json::object();
    state["dllPath"] = dllPath;
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& e : entries) {
        nlohmann::json o = nlohmann::json::object();
        o["offset"] = e.offset;
        o["original"] = base64Encode(e.original);
        o["patched"] = base64Encode(e.patched);
        o["name"] = e.name;
        arr.push_back(std::move(o));
    }
    state["entries"] = arr;

    std::ofstream out(dllPath, std::ios::binary | std::ios::trunc);
    if (!out) { err = "无法写入 gamescale.core.dll: " + dllPath; return false; }
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    out.close();

    std::ofstream st(statePath, std::ios::binary | std::ios::trunc);
    if (!st) { err = "无法写入补丁状态文件: " + statePath; return false; }
    st << state.dump(2);
    st.close();

    patchedCount = static_cast<int>(entries.size());
    return true;
}

bool restoreGamescaleFile(const std::string& statePath, std::string& err) {
    std::ifstream in(statePath, std::ios::binary);
    if (!in) { err = "找不到 gamescale 补丁状态文件: " + statePath; return false; }
    nlohmann::json state;
    try { in >> state; } catch (...) { err = "状态文件不是有效 JSON"; return false; }
    in.close();

    std::string dllPath = state.value("dllPath", "");
    if (dllPath.empty() || !state.contains("entries")) { err = "状态文件缺少必要字段"; return false; }

    std::ifstream m(dllPath, std::ios::binary);
    if (!m) { err = "无法读取 gamescale.core.dll: " + dllPath; return false; }
    Bytes data((std::istreambuf_iterator<char>(m)), std::istreambuf_iterator<char>());
    m.close();

    std::vector<GamescalePatchEntry> entries;
    for (const auto& o : state["entries"]) {
        GamescalePatchEntry e;
        e.offset = o.value("offset", uint64_t(0));
        auto orig = base64Decode(o.value("original", ""));
        if (orig) e.original = *orig;
        e.name = o.value("name", "");
        entries.push_back(std::move(e));
    }
    restoreGamescalePatches(data, entries);

    std::ofstream out(dllPath, std::ios::binary | std::ios::trunc);
    if (!out) { err = "无法写入 gamescale.core.dll: " + dllPath; return false; }
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    out.close();
    return true;
}

} // namespace millennium
