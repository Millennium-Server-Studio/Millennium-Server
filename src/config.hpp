#pragma once

#include <string>

namespace millennium {

struct Config {
    std::string host = "127.0.0.1";
    int port = 8080;
    std::string dataDir = "data";
    std::string databasePath;          // default: <dataDir>/millennium.sqlite3
    std::string adminKey;              // empty = loopback only
    std::string gatewayRsaPrivateKeyPath; // default: <dataDir>/gateway_private_key.pem
    std::string gatewayRsaPrivateKeyPem;
    int rsaBits = 2048;
    std::string sqlCipherKey;
    std::string sqlCipherLicense;
    std::string toySharedAesKeyHex;       // toy-SDK pre-gateway AES key (hex); empty = not configured
    long long authCurrentVersion = 446690;
    std::string gameVersion = "1.96.485453";
    std::string defaultConnectionGroup = "live";
    std::string defaultConnectionMode = "no";
    std::string connectionGroupsJson;
    std::string aesSessionsPath;       // default: <dataDir>/gateway_aes_sessions.json
    int threadPool = 8;
    bool logRequests = true;
    bool debugGatewayDump = false;     // 把网关请求/响应明文写入数据目录（仅调试用）
    std::string clientInstallDir;      // Steam install root, e.g. D:\SteamLibrary\steamapps\common\BlueArchive
    bool autoPatchClientMetadata = false; // splice our gateway RSA key into global-metadata.dat at startup
    bool autoPatchGamescale = false;   // 启动时改写 gamescale.core.dll 的 base URL 到本机（可逆）
    std::string gamescaleDllPath;      // 默认 <clientInstallDir>/BlueArchive_Data/Plugins/x86_64/gamescale.core.dll
    // 账号身份：与官方 IAS/IMS 会话令牌保持一致（客户端会本地校验一致性）。
    std::string steamId64 = "76561198676230977";   // 本机 Steam 账号的 64 位 ID
    std::string npSn = "20790000042575535";        // Nexon Play 账号 ID（官方 primary guid 用它）
    std::string accountUid = "1538019770";         // IAS 账号内部 uid（ticket/game-token 用它）

    static Config load(const std::string& path);
    void applyDefaults();
};

} // namespace millennium
