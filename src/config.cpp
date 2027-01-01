#include "config.hpp"

#include <fstream>
#include <stdexcept>

#include <nlohmann/json.hpp>

namespace millennium {

namespace {
// Baked default with empty ApiUrl/GatewayUrl; replaced in applyDefaults with local URLs.
const char* kEmptyConnectionGroupsJson =
    "[{\"Name\":\"review\",\"ApiUrl\":\"\",\"GatewayUrl\":\"\",\"DisableWebviewBanner\":true,\"NXSID\":\"stage-review\"},"
    "{\"Name\":\"stage-beta\",\"ApiUrl\":\"\",\"GatewayUrl\":\"\",\"DisableWebviewBanner\":true,\"NXSID\":\"stage-beta\"},"
    "{\"Name\":\"live\",\"OverrideConnectionGroups\":["
    "{\"Name\":\"kr\",\"ApiUrl\":\"\",\"GatewayUrl\":\"\",\"NXSID\":\"live-kr\"},"
    "{\"Name\":\"tw\",\"ApiUrl\":\"\",\"GatewayUrl\":\"\",\"NXSID\":\"live-tw\"},"
    "{\"Name\":\"asia\",\"ApiUrl\":\"\",\"GatewayUrl\":\"\",\"NXSID\":\"live-asia\"},"
    "{\"Name\":\"na\",\"ApiUrl\":\"\",\"GatewayUrl\":\"\",\"NXSID\":\"live-na\"},"
    "{\"Name\":\"global\",\"ApiUrl\":\"\",\"GatewayUrl\":\"\",\"NXSID\":\"live-global\"}]}]";

std::string buildConnectionGroupsJson(const std::string& apiUrl, const std::string& gatewayUrl) {
    auto group = [&](const char* name, const char* nxid) {
        nlohmann::json g = nlohmann::json::object();
        g["Name"] = name;
        g["ApiUrl"] = apiUrl;
        g["GatewayUrl"] = gatewayUrl;
        g["DisableWebviewBanner"] = true;
        g["NXSID"] = nxid;
        return g;
    };
    nlohmann::json overrides = nlohmann::json::array();
    for (const char* n : {"kr", "tw", "asia", "na", "global"}) {
        std::string nxid = std::string("live-") + n;
        overrides.push_back(group(n, nxid.c_str()));
    }
    nlohmann::json live = group("live", "");
    live.erase("DisableWebviewBanner");
    live.erase("NXSID");
    live["OverrideConnectionGroups"] = overrides;

    nlohmann::json arr = nlohmann::json::array();
    arr.push_back(group("review", "stage-review"));
    arr.push_back(group("stage-beta", "stage-beta"));
    arr.push_back(live);
    return arr.dump();
}

} // namespace

// Public SQLCipher material for the client's bundled ExcelDB.db (the client ships it
// encrypted and expects the gateway handshake to hand the key back). These are the
// client's own asset-DB parameters, not a secret of any server.
namespace {
const char* kDefaultSqlCipherKey = "05f508236ff3dc4e5dc7cb6fcea0ede0d90a89753dc5e5d36c30393e9b072f48";
const char* kDefaultSqlCipherLicense =
    "OmNpZDowMDFWSjAwMDAwY3pzaVlZQVE6cGxhdGZvcm06MjY6ZXhwaXJlOm5ldmVyOnZlcnNpb246MTpsaWJ2ZXI6NC4xMC4wOmhtYWM6ODQ1Y2JkMzQ0MDc3YjIxNmRlYTgyOWI3OTIyMzRkM2UwYmUyMzNhYw==";
} // namespace

void Config::applyDefaults() {
    if (dataDir.empty()) dataDir = "data";
    if (databasePath.empty()) databasePath = dataDir + "/millennium.sqlite3";
    if (gatewayRsaPrivateKeyPath.empty()) gatewayRsaPrivateKeyPath = dataDir + "/gateway_private_key.pem";
    if (aesSessionsPath.empty()) aesSessionsPath = dataDir + "/gateway_aes_sessions.json";
    if (defaultConnectionGroup.empty()) defaultConnectionGroup = "live";
    if (defaultConnectionMode.empty()) defaultConnectionMode = "no";
    if (host.empty()) host = "127.0.0.1";
    if (rsaBits < 2048) rsaBits = 2048;
    if (threadPool < 1) threadPool = 1;
    if (sqlCipherKey.empty()) sqlCipherKey = kDefaultSqlCipherKey;
    if (sqlCipherLicense.empty()) sqlCipherLicense = kDefaultSqlCipherLicense;

    std::string apiUrl = "http://" + host + ":" + std::to_string(port) + "/api/";
    if (connectionGroupsJson.empty() || connectionGroupsJson == kEmptyConnectionGroupsJson) {
        connectionGroupsJson = buildConnectionGroupsJson(apiUrl, apiUrl);
    }
}

Config Config::load(const std::string& path) {
    Config cfg;
    if (!path.empty()) {
        std::ifstream in(path, std::ios::binary);
        if (!in) throw std::runtime_error("无法读取配置文件: " + path);
        nlohmann::json j;
        try {
            in >> j;
        } catch (const std::exception& e) {
            throw std::runtime_error(std::string("配置文件不是有效的 JSON: ") + e.what());
        }
        auto getString = [&](const char* key, std::string& target) {
            if (j.contains(key) && j[key].is_string()) target = j[key].get<std::string>();
        };
        auto getInt = [&](const char* key, int& target) {
            if (j.contains(key) && j[key].is_number_integer()) target = j[key].get<int>();
        };
        getString("host", cfg.host);
        getInt("port", cfg.port);
        getString("dataDir", cfg.dataDir);
        getString("databasePath", cfg.databasePath);
        getString("adminKey", cfg.adminKey);
        getString("gatewayRsaPrivateKeyPath", cfg.gatewayRsaPrivateKeyPath);
        getString("gatewayRsaPrivateKeyPem", cfg.gatewayRsaPrivateKeyPem);
        getInt("rsaBits", cfg.rsaBits);
        getString("sqlCipherKey", cfg.sqlCipherKey);
        getString("sqlCipherLicense", cfg.sqlCipherLicense);
        getString("toySharedAesKeyHex", cfg.toySharedAesKeyHex);
        getString("gameVersion", cfg.gameVersion);
        getString("defaultConnectionGroup", cfg.defaultConnectionGroup);
        getString("defaultConnectionMode", cfg.defaultConnectionMode);
        getString("connectionGroupsJson", cfg.connectionGroupsJson);
        getString("aesSessionsPath", cfg.aesSessionsPath);
        getInt("threadPool", cfg.threadPool);
        getString("clientInstallDir", cfg.clientInstallDir);
        getString("gamescaleDllPath", cfg.gamescaleDllPath);
        getString("steamId64", cfg.steamId64);
        getString("npSn", cfg.npSn);
        getString("accountUid", cfg.accountUid);
        if (j.contains("logRequests") && j["logRequests"].is_boolean()) cfg.logRequests = j["logRequests"].get<bool>();
        if (j.contains("debugGatewayDump") && j["debugGatewayDump"].is_boolean()) cfg.debugGatewayDump = j["debugGatewayDump"].get<bool>();
        if (j.contains("autoPatchClientMetadata") && j["autoPatchClientMetadata"].is_boolean()) {
            cfg.autoPatchClientMetadata = j["autoPatchClientMetadata"].get<bool>();
        }
        if (j.contains("autoPatchGamescale") && j["autoPatchGamescale"].is_boolean()) {
            cfg.autoPatchGamescale = j["autoPatchGamescale"].get<bool>();
        }
        if (j.contains("authCurrentVersion") && j["authCurrentVersion"].is_number_integer()) {
            cfg.authCurrentVersion = j["authCurrentVersion"].get<long long>();
        }
    }
    cfg.applyDefaults();
    return cfg;
}

} // namespace millennium
