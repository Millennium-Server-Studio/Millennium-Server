#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>

#include "config.hpp"
#include "client_patch.hpp"
#include "gamescale_patch.hpp"
#include "crypto.hpp"
#include "http_server.hpp"

namespace {

std::atomic<bool> gStopRequested{false};

void handleSignal(int) { gStopRequested.store(true); }

void printUsage() {
    std::cout << "Millennium Server - 蔚蓝档案原创开源服务器\n"
                 "用法:\n"
                 "  millennium-server [选项]\n"
                 "选项:\n"
                 "  --config <路径>      配置文件路径（默认读取当前目录 config.json，若不存在则使用内置默认配置）\n"
                 "  --host <地址>        覆盖监听地址（默认 127.0.0.1）\n"
                 "  --port <端口>        覆盖监听端口（默认 8080）\n"
                 "  --data-dir <目录>    覆盖数据目录（默认 data）\n"
                 "  --admin-key <密钥>   覆盖管理 API 密钥（留空则仅允许本机访问）\n"
                 "  --patch-client <目录>  把自研网关公钥写进该安装目录的 global-metadata.dat 后退出\n"
                 "  --restore-client <目录>  从补丁状态文件还原该安装目录的 global-metadata.dat 后退出\n"
                 "  --patch-gamescale <目录>  改写该安装目录 gamescale.core.dll 的 base URL 到本机后退出\n"
                 "  --restore-gamescale <目录>  从状态文件还原 gamescale.core.dll 后退出\n"
                 "  --help               显示此帮助\n"
              << std::endl;
}

} // namespace

int main(int argc, char** argv) {
    std::string configPath;
    bool configExplicit = false;
    std::string hostOverride;
    std::string dataDirOverride;
    std::string adminKeyOverride;
    int portOverride = -1;
    bool adminKeySet = false;
    std::string patchClientDir;
    std::string restoreClientDir;
    std::string patchGamescaleDir;
    std::string restoreGamescaleDir;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto nextValue = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "选项 " << name << " 缺少参数值" << std::endl;
                std::exit(2);
            }
            return argv[++i];
        };
        if (arg == "--help" || arg == "-h") {
            printUsage();
            return 0;
        } else if (arg == "--config") {
            configPath = nextValue("--config");
            configExplicit = true;
        } else if (arg == "--host") {
            hostOverride = nextValue("--host");
        } else if (arg == "--port") {
            std::string v = nextValue("--port");
            try {
                portOverride = std::stoi(v);
            } catch (...) {
                std::cerr << "无效的端口: " << v << std::endl;
                return 2;
            }
            if (portOverride < 0 || portOverride > 65535) {
                std::cerr << "端口超出范围: " << v << std::endl;
                return 2;
            }
        } else if (arg == "--data-dir") {
            dataDirOverride = nextValue("--data-dir");
        } else if (arg == "--admin-key") {
            adminKeyOverride = nextValue("--admin-key");
            adminKeySet = true;
        } else if (arg == "--patch-client") {
            patchClientDir = nextValue("--patch-client");
        } else if (arg == "--restore-client") {
            restoreClientDir = nextValue("--restore-client");
        } else if (arg == "--patch-gamescale") {
            patchGamescaleDir = nextValue("--patch-gamescale");
        } else if (arg == "--restore-gamescale") {
            restoreGamescaleDir = nextValue("--restore-gamescale");
        } else {
            std::cerr << "未知选项: " << arg << std::endl;
            printUsage();
            return 2;
        }
    }

    if (!configExplicit) {
        std::error_code ec;
        if (std::filesystem::exists("config.json", ec)) configPath = "config.json";
    }

    millennium::Config cfg;
    try {
        cfg = millennium::Config::load(configPath);
    } catch (const std::exception& e) {
        std::cerr << "加载配置失败: " << e.what() << std::endl;
        return 1;
    }

    if (!hostOverride.empty()) cfg.host = hostOverride;
    if (portOverride >= 0) cfg.port = portOverride;
    if (adminKeySet) cfg.adminKey = adminKeyOverride;
    if (!dataDirOverride.empty()) {
        std::string oldDir = cfg.dataDir;
        cfg.dataDir = dataDirOverride;
        if (cfg.databasePath == oldDir + "/millennium.sqlite3") cfg.databasePath = cfg.dataDir + "/millennium.sqlite3";
        if (cfg.gatewayRsaPrivateKeyPath == oldDir + "/gateway_private_key.pem") cfg.gatewayRsaPrivateKeyPath = cfg.dataDir + "/gateway_private_key.pem";
        if (cfg.aesSessionsPath == oldDir + "/gateway_aes_sessions.json") cfg.aesSessionsPath = cfg.dataDir + "/gateway_aes_sessions.json";
    }
    cfg.applyDefaults();

    // One-shot client patch/restore utilities, independent of the running server.
    if (!patchClientDir.empty() || !restoreClientDir.empty()) {
        if (!patchClientDir.empty() && !restoreClientDir.empty()) {
            std::cerr << "--patch-client 与 --restore-client 不能同时使用" << std::endl;
            return 2;
        }
        std::error_code ec;
        if (!patchClientDir.empty()) {
            std::filesystem::create_directories(cfg.dataDir, ec);
            millennium::RsaKey rsa;
            if (!rsa.loadOrGenerate(cfg.gatewayRsaPrivateKeyPath, cfg.gatewayRsaPrivateKeyPem, 4096)) {
                std::cerr << "无法加载或生成 4096 位网关 RSA 密钥: " << cfg.gatewayRsaPrivateKeyPath << std::endl;
                return 1;
            }
            std::string metadataPath = patchClientDir + "/BlueArchive_Data/il2cpp_data/Metadata/global-metadata.dat";
            std::string statePath = cfg.dataDir + "/client_metadata_patch.json";
            std::string err;
            if (!millennium::applyGatewayKeyFile(metadataPath, rsa.publicPem(), statePath, err)) {
                std::cerr << "修补客户端元数据失败: " << err << std::endl;
                return 1;
            }
            std::cout << "已修补客户端网关公钥: " << metadataPath << std::endl;
            std::cout << "补丁状态文件: " << statePath << std::endl;
            return 0;
        }
        {
            std::string statePath = cfg.dataDir + "/client_metadata_patch.json";
            std::string err;
            if (!millennium::restoreGatewayKeyFile(statePath, err)) {
                std::cerr << "还原客户端元数据失败: " << err << std::endl;
                return 1;
            }
            std::cout << "已还原客户端网关公钥" << std::endl;
            return 0;
        }
    }

    // One-shot gamescale.core.dll base-URL patch/restore utilities.
    if (!patchGamescaleDir.empty() || !restoreGamescaleDir.empty()) {
        if (!patchGamescaleDir.empty() && !restoreGamescaleDir.empty()) {
            std::cerr << "--patch-gamescale 与 --restore-gamescale 不能同时使用" << std::endl;
            return 2;
        }
        std::error_code ec;
        std::string statePath = cfg.dataDir + "/gamescale_patch.json";
        std::string dllPath = cfg.gamescaleDllPath;
        if (!patchGamescaleDir.empty()) {
            std::filesystem::create_directories(cfg.dataDir, ec);
            if (dllPath.empty()) {
                dllPath = patchGamescaleDir + "/BlueArchive_Data/Plugins/x86_64/gamescale.core.dll";
            }
            std::string err;
            int n = 0;
            if (!millennium::applyGamescaleFile(dllPath, cfg.host, cfg.port, statePath, err, n)) {
                std::cerr << "改写 gamescale.core.dll 失败: " << err << std::endl;
                return 1;
            }
            std::cout << "已改写 gamescale.core.dll base URL（" << n << " 处）: " << dllPath << std::endl;
            std::cout << "补丁状态文件: " << statePath << std::endl;
            return 0;
        }
        {
            std::string err;
            if (!millennium::restoreGamescaleFile(statePath, err)) {
                std::cerr << "还原 gamescale.core.dll 失败: " << err << std::endl;
                return 1;
            }
            std::cout << "已还原 gamescale.core.dll" << std::endl;
            return 0;
        }
    }

    millennium::App app(std::move(cfg));
    std::string err;
    if (!app.init(err)) {
        std::cerr << "初始化失败: " << err << std::endl;
        return 1;
    }
    if (!app.start(err)) {
        std::cerr << "启动失败: " << err << std::endl;
        return 1;
    }

    const millennium::Config& running = app.config();
    std::cout << "Millennium Server 已启动\n"
              << "  监听地址: http://" << running.host << ":" << app.boundPort() << "\n"
              << "  数据目录: " << running.dataDir << "\n"
              << "  数据库:   " << running.databasePath << "\n"
              << "  管理接口: " << (running.adminKey.empty() ? "未配置 adminKey（仅本机回环可用）" : "已启用 X-Admin-Key 鉴权") << "\n"
              << "  按 Ctrl+C 停止服务" << std::endl;

    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    while (!gStopRequested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    std::cout << "正在停止 Millennium Server..." << std::endl;
    app.stop();
    std::cout << "Millennium Server 已停止" << std::endl;
    return 0;
}
