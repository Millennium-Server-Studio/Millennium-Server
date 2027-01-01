#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "util.hpp"

namespace millennium {

// gamescale.core.dll 里内联了若干完整的 base URL 字符串（null 结尾），原生 SDK 用它们
// 拼接 IAS / IMS / Toy / insign 等请求地址。把这些串改写到本机 loopback（http://），
// 可以让原生 gamescale 客户端绕开 TLS 固定与外部代理，直接连我们的本地服务端。
//
// 本模块只做“按完整字符串 + null 精确匹配、替换为更短串并 null 填充”的可逆二进制补丁，
// 并在数据目录留下 sidecar 状态文件用于还原。仓库不附带任何 gamescale.core.dll。

struct GamescalePatchTarget {
    std::string needle;      // 原始完整 base URL（不含 null）
    std::string replacement; // 本机 loopback 版本，长度必须 <= needle
};

// 根据本机 host/port 生成补丁目标表。
std::vector<GamescalePatchTarget> gamescalePatchTargets(const std::string& host, int port);

struct GamescalePatchEntry {
    uint64_t offset = 0;
    Bytes original;   // 含 null 的原始字节
    Bytes patched;    // 含 null 的替换字节
    std::string name;
};

// 在整块数据里定位并就地打补丁，返回实际写入的条目（含偏移与原字节，用于还原）。
// 找不到或歧义的目标会被跳过（fail-safe，不破坏文件）。
std::vector<GamescalePatchEntry> applyGamescalePatches(Bytes& data,
                                                       const std::vector<GamescalePatchTarget>& targets);

// 依据已记录的条目还原。
void restoreGamescalePatches(Bytes& data, const std::vector<GamescalePatchEntry>& entries);

// 文件级：读取 dllPath，打补丁，写回，并保存 sidecar。返回是否成功。
bool applyGamescaleFile(const std::string& dllPath, const std::string& host, int port,
                        const std::string& statePath, std::string& err, int& patchedCount);

// 文件级：按 sidecar 还原 dll。
bool restoreGamescaleFile(const std::string& statePath, std::string& err);

} // namespace millennium
