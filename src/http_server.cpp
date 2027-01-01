#include "http_server.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>

#include <cpp-httplib/httplib.h>

#include "sdk.hpp"
#include "toy.hpp"
#include "ias.hpp"
#include "client_patch.hpp"
#include "gamescale_patch.hpp"

namespace millennium {

namespace {

const char* kJsonContentType = "application/json; charset=utf-8";

void sendJson(httplib::Response& res, int status, const ojson& body) {
    res.status = status;
    res.set_content(body.dump(), kJsonContentType);
}

void sendError(httplib::Response& res, int status, const std::string& message) {
    ojson j = ojson::object();
    j["ok"] = false;
    j["error"] = message;
    sendJson(res, status, j);
}

std::vector<std::string> splitPath(const std::string& path) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : path) {
        if (c == '/') {
            if (!cur.empty()) {
                parts.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    return parts;
}

bool parseBodyJson(const httplib::Request& req, json& out) {
    try {
        out = json::parse(req.body);
        return out.is_object();
    } catch (...) {
        return false;
    }
}

int64_t bodyInt(const json& j, const char* key, int64_t fallback = 0) {
    if (!j.contains(key)) return fallback;
    int64_t out = fallback;
    if (parseInt64(j[key], out)) return out;
    return fallback;
}

bool bodyBool(const json& j, const char* key, bool fallback = false) {
    if (!j.contains(key)) return fallback;
    const auto& v = j[key];
    if (v.is_boolean()) return v.get<bool>();
    if (v.is_number_integer()) return v.get<int64_t>() != 0;
    return fallback;
}

bool endsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

void replaceAll(std::string& target, const std::string& from, const std::string& to) {
    size_t pos = 0;
    while ((pos = target.find(from, pos)) != std::string::npos) {
        target.replace(pos, from.size(), to);
        pos += to.size();
    }
}

const std::vector<int>& supportedProtocols() {
    static const std::vector<int> ids = {
        1, 2, 3, 4,
        1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 1015, 1016, 1017,
        1018, 1019, 1020, 1021, 1022, 1023, 1024, 1025,
        2000, 2008, 3000, 4000, 4001, 4003, 5000, 5001, 6000, 7000, 7001, 7002, 7003, 7004, 10006,
        12000, 12001, 12002, 12003, 15000, 15001, 15002, 16000,        17018, 19000, 20000, 21000, 22001, 27002, 28001, 29005, 30041, 33000, 36000, 36001, 37000, 37001, 39006, 44000,
        45000, 46000, 46001, 46004, 47000, 49000, 49004, 50000, 50001, 50002, 50003, 53000,
    };
    return ids;
}

} // namespace

App::App(Config config) : config_(std::move(config)), aesStore_(config_.aesSessionsPath) {}

App::~App() {
    stop();
}

bool App::init(std::string& err) {
    std::error_code ec;
    if (!config_.dataDir.empty()) std::filesystem::create_directories(config_.dataDir, ec);
    auto ensureParent = [](const std::string& file) {
        std::filesystem::path p(file);
        if (p.has_parent_path()) {
            std::error_code e;
            std::filesystem::create_directories(p.parent_path(), e);
        }
    };
    ensureParent(config_.databasePath);
    ensureParent(config_.aesSessionsPath);
    ensureParent(config_.gatewayRsaPrivateKeyPath);

    if (!storage_.open(config_.databasePath, err)) {
        if (err.empty()) err = "无法打开数据库";
        return false;
    }
    // The client patches a 4096-bit public key into its metadata; the patch only fits
    // when our gateway key is 4096-bit as well.
    if (config_.autoPatchClientMetadata && config_.rsaBits != 4096) {
        config_.rsaBits = 4096;
    }
    if (!rsaKey_.loadOrGenerate(config_.gatewayRsaPrivateKeyPath, config_.gatewayRsaPrivateKeyPem, config_.rsaBits)) {
        err = "无法加载或生成网关 RSA 密钥";
        return false;
    }
    aesStore_.load();
    crypto_ = std::make_unique<SessionCryptoService>(config_, rsaKey_, aesStore_);
    dispatcher_ = std::make_unique<Dispatcher>(storage_, config_, *crypto_);
    gateway_ = std::make_unique<Gateway>(config_, rsaKey_, aesStore_, *dispatcher_);

    // Splice our gateway RSA key into the installed client's metadata so the real
    // client encrypts its handshake against our key instead of the official one.
    if (config_.autoPatchClientMetadata && !config_.clientInstallDir.empty()) {
        std::string metadataPath = config_.clientInstallDir + "/BlueArchive_Data/il2cpp_data/Metadata/global-metadata.dat";
        clientPatchStatePath_ = config_.dataDir + "/client_metadata_patch.json";
        std::string patchErr;
        if (applyGatewayKeyFile(metadataPath, rsaKey_.publicPem(), clientPatchStatePath_, patchErr)) {
            clientPatched_ = true;
            std::cout << "已修补客户端网关公钥: " << metadataPath << std::endl;
        } else {
            std::cerr << "警告：修补客户端元数据失败: " << patchErr << std::endl;
        }
    }

    // 把 gamescale.core.dll 的 base URL 改写到本机，让原生 SDK 直连我们（绕开 TLS 固定）。
    if (config_.autoPatchGamescale) {
        std::string dllPath = config_.gamescaleDllPath;
        if (dllPath.empty() && !config_.clientInstallDir.empty()) {
            dllPath = config_.clientInstallDir + "/BlueArchive_Data/Plugins/x86_64/gamescale.core.dll";
        }
        if (!dllPath.empty()) {
            gamescalePatchStatePath_ = config_.dataDir + "/gamescale_patch.json";
            std::string gsErr;
            int n = 0;
            if (applyGamescaleFile(dllPath, config_.host, config_.port == 0 ? 8080 : config_.port,
                                   gamescalePatchStatePath_, gsErr, n)) {
                gamescalePatched_ = true;
                std::cout << "已改写 gamescale.core.dll base URL（" << n << " 处）: " << dllPath << std::endl;
            } else {
                std::cerr << "警告：改写 gamescale.core.dll 失败: " << gsErr << std::endl;
            }
        }
    }

    {
        std::ifstream logo("assets/logo.png", std::ios::binary);
        if (logo) {
            logoBytes_.assign(std::istreambuf_iterator<char>(logo), std::istreambuf_iterator<char>());
        }
    }

    server_ = std::make_unique<httplib::Server>();
    server_->set_payload_max_length(64ull * 1024ull * 1024ull);
    server_->set_read_timeout(30, 0);
    server_->set_write_timeout(30, 0);
    server_->new_task_queue = [n = config_.threadPool]() { return new httplib::ThreadPool(static_cast<size_t>(n)); };
    if (config_.logRequests) {
        server_->set_logger([](const httplib::Request& req, const httplib::Response& res) {
            std::cout << "[http] " << req.method << " " << req.path << " -> " << res.status << std::endl;
        });
    }
    registerRoutes();
    return true;
}

bool App::start(std::string& err) {
    if (!server_) {
        err = "服务尚未初始化";
        return false;
    }
    if (config_.port == 0) {
        int p = server_->bind_to_any_port(config_.host);
        if (p <= 0) {
            err = "无法绑定随机端口";
            return false;
        }
        boundPort_ = p;
    } else {
        if (!server_->bind_to_port(config_.host, config_.port)) {
            err = "无法绑定 " + config_.host + ":" + std::to_string(config_.port);
            return false;
        }
        boundPort_ = config_.port;
    }
    running_.store(true);
    listenThread_ = std::thread([this]() {
        server_->listen_after_bind();
        running_.store(false);
    });
    server_->wait_until_ready();
    return true;
}

void App::stop() {
    if (server_) server_->stop();
    if (listenThread_.joinable()) listenThread_.join();
    running_.store(false);
    if (clientPatched_ && !clientPatchStatePath_.empty()) {
        std::string restoreErr;
        if (restoreGatewayKeyFile(clientPatchStatePath_, restoreErr)) {
            clientPatched_ = false;
            std::cout << "已恢复客户端网关公钥" << std::endl;
        } else {
            std::cerr << "警告：恢复客户端元数据失败: " << restoreErr << std::endl;
        }
    }
    if (gamescalePatched_ && !gamescalePatchStatePath_.empty()) {
        std::string gsErr;
        if (restoreGamescaleFile(gamescalePatchStatePath_, gsErr)) {
            gamescalePatched_ = false;
            std::cout << "已还原 gamescale.core.dll" << std::endl;
        } else {
            std::cerr << "警告：还原 gamescale.core.dll 失败: " << gsErr << std::endl;
        }
    }
}

std::string App::buildStatusPage() {
    std::string html = R"HTML(<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Millennium Server 控制台</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; font-family: "Segoe UI", "Microsoft YaHei", sans-serif; background: #f4f6fb; color: #1f2937; }
  header { display: flex; align-items: center; gap: 20px; padding: 28px 6vw 12px; }
  header img { border-radius: 20px; box-shadow: 0 6px 18px rgba(37, 99, 235, 0.25); }
  h1 { margin: 0 0 6px; font-size: 30px; letter-spacing: 0.5px; }
  .sub { margin: 0; color: #4b5563; }
  main { display: grid; gap: 16px; padding: 16px 6vw 32px; max-width: 1080px; }
  .card { background: #ffffff; border-radius: 14px; padding: 18px 22px; box-shadow: 0 2px 10px rgba(15, 23, 42, 0.06); }
  .card h2 { margin: 0 0 10px; font-size: 18px; }
  code { background: #eef2ff; padding: 1px 6px; border-radius: 5px; color: #3730a3; }
  ul { margin: 8px 0 0; padding-left: 20px; line-height: 1.9; }
  footer { padding: 12px 6vw 28px; color: #6b7280; font-size: 13px; }
</style>
</head>
<body>
<header>
  <img src="/assets/logo.png" alt="Millennium Server Logo" width="96" height="96">
  <div>
    <h1>Millennium Server</h1>
    <p class="sub">《蔚蓝档案》开源服务器 · 原创 C++20 实现</p>
  </div>
</header>
<main>
  <section class="card">
    <h2>运行状态</h2>
    <ul>
      <li>监听地址：<code>http://{{HOST}}:{{PORT}}</code></li>
      <li>游戏版本：<code>{{GAMEVERSION}}</code></li>
      <li>已创建账号数：<strong>{{ACCOUNTS}}</strong></li>
      <li>网关接口：<code>POST /api/gateway</code>（multipart 字段 <code>mx</code>）</li>
      <li>健康检查：<code>GET /Queuing/Ping</code> → <code>Pong</code></li>
      <li>会话加密握手：<code>Queuing_GetCryptoKeys</code> / <code>Account_PassCheck</code></li>
    </ul>
  </section>
  <section class="card">
    <h2>管理接口</h2>
    <p>管理 API 位于 <code>/api/admin</code>，需要请求头 <code>X-Admin-Key</code>；未配置管理密钥时仅允许本机回环访问。</p>
    <ul>
      <li><code>GET /api/admin/status</code> — 服务状态与协议覆盖</li>
      <li><code>GET /api/admin/accounts</code> — 账号列表</li>
      <li><code>GET /api/admin/accounts/:id</code> — 账号详情（货币、邮件、物品等）</li>
      <li><code>POST /api/admin/accounts/:id/mail</code> — 发送邮件（含附件）</li>
      <li><code>POST /api/admin/accounts/:id/currency</code> — 调整货币</li>
      <li><code>POST /api/admin/accounts/:id/items</code> — 直接结算奖励</li>
      <li><code>POST /api/admin/accounts/:id/flags</code> — 强制服务通知位</li>
      <li><code>POST /api/admin/accounts/:id/revoke-session</code> — 吊销会话</li>
      <li><code>POST /api/admin/accounts/:id/reset</code> — 重置账号数据</li>
      <li><code>DELETE /api/admin/accounts/:id/mails/:mailId</code> — 删除邮件</li>
    </ul>
  </section>
  <section class="card">
    <h2>说明</h2>
    <p>本项目为原创学习研究实现，仅参考公开协议行为，不包含任何游戏客户端、游戏资源或 FlatData 数据表，与 NEXON / NEXON Games 无任何关联。详见项目 <code>README.md</code>。</p>
  </section>
</main>
<footer>Millennium Server · AGPL-3.0 · 仅限学习与研究使用</footer>
</body>
</html>
)HTML";
    replaceAll(html, "{{HOST}}", config_.host);
    replaceAll(html, "{{PORT}}", std::to_string(boundPort_));
    replaceAll(html, "{{GAMEVERSION}}", config_.gameVersion);
    replaceAll(html, "{{ACCOUNTS}}", std::to_string(storage_.listAccounts().size()));
    return html;
}

void App::registerRoutes() {
    auto& srv = *server_;

    srv.Get("/Queuing/Ping", [](const httplib::Request&, httplib::Response& res) {
        res.status = 200;
        res.set_content("Pong", "text/plain");
    });
    srv.Get("/api/Queuing/Ping", [](const httplib::Request&, httplib::Response& res) {
        res.status = 200;
        res.set_content("Pong", "text/plain");
    });
    srv.Get("/api/gateway", [](const httplib::Request&, httplib::Response& res) {
        res.status = 200;
        res.body = "";
    });
    srv.Post("/api/gateway", [this](const httplib::Request& req, httplib::Response& res) {
        auto it = req.form.files.find("mx");
        if (it == req.form.files.end()) {
            res.status = 400;
            res.set_content("Expecting an mx file", "text/plain");
            return;
        }
        const std::string& content = it->second.content;
        Bytes mx(content.begin(), content.end());
        auto t0 = std::chrono::steady_clock::now();
        std::string out = gateway_->process(mx);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        if (config_.logRequests) {
            std::cout << "[gateway] mx=" << mx.size() << "B -> " << out.size() << "B (" << ms << "ms)" << std::endl;
        }
        if (config_.debugGatewayDump) {
            // 仅在显式开启调试开关时，把网关请求/响应写入数据目录，便于离线分析。
            std::ofstream gl(config_.dataDir + "/gateway_log.txt", std::ios::binary | std::ios::app);
            if (gl) {
                gl << "=== " << mx.size() << "B -> " << out.size() << "B (" << ms << "ms) ===\n";
                gl << "RESP: " << out << "\n";
            }
            std::ofstream mxlog(config_.dataDir + "/last_mx.bin", std::ios::binary | std::ios::trunc);
            if (mxlog) mxlog.write(content.data(), static_cast<std::streamsize>(content.size()));
            std::ofstream respLog(config_.dataDir + "/last_resp.txt", std::ios::binary | std::ios::trunc);
            if (respLog) respLog.write(out.data(), static_cast<std::streamsize>(out.size()));
        }
        res.status = 200;
        // 官方网关响应体是 GZIP 压缩的 JSON（游戏代码对 /api/gateway 响应强制 gunzip）。
        // 返回未压缩 JSON 会让客户端解压缩失败、反复重发 Queuing_GetAuthTicket 并最终报 5001。
        Bytes gz = gzipCompress(Bytes(out.begin(), out.end()));
        res.set_content(std::string(gz.begin(), gz.end()), kJsonContentType);
    });

    auto serverConfig = [this](const httplib::Request& req, httplib::Response& res) {
        const std::string marker = "/server_config/";
        size_t pos = req.path.find(marker);
        std::string filename = pos == std::string::npos ? std::string() : req.path.substr(pos + marker.size());
        if (endsWith(filename, ".csv")) {
            res.status = 200;
            res.set_content("", "text/csv");
            return;
        }
        if (filename.find("_Live") != std::string::npos && endsWith(filename, ".json")) {
            ojson j = ojson::object();
            j["DefaultConnectionGroup"] = config_.defaultConnectionGroup;
            j["DefaultConnectionMode"] = config_.defaultConnectionMode;
            j["ConnectionGroupsJson"] = config_.connectionGroupsJson;
            j["desc"] = config_.gameVersion;
            res.status = 200;
            res.set_content(j.dump(), "text/plain");
            return;
        }
        res.status = 404;
        res.body = "";
    };
    srv.Get("/com.nexon.bluearchive/server_config/:filename", serverConfig);
    srv.Get("/com.nexon.bluearchivesteam/server_config/:filename", serverConfig);

    registerSdkRoutes(srv, config_);
    registerToyRoutes(srv, config_);
    registerIasRoutes(srv, config_);

    srv.Post("/log", [this](const httplib::Request& req, httplib::Response& res) {
        if (config_.logRequests) {
            std::string snippet = req.body.substr(0, 500);
            std::cout << "[client-log] " << snippet << std::endl;
        }
        res.status = 200;
        res.body = "";
    });

    // 客户端错误上报端点：官方客户端把异常/弹窗错误（含错误码）POST 到这里。
    // 完整落盘用于定位「驗證無效 (5001)」这类客户端侧错误的真实来源。
    srv.Post("/gameclient/log", [this](const httplib::Request& req, httplib::Response& res) {
        if (config_.logRequests) {
            std::cout << "[gameclient-log] " << req.body.substr(0, 800) << std::endl;
            std::ofstream gl(config_.dataDir + "/client_errors.log", std::ios::binary | std::ios::app);
            if (gl) gl << req.body << "\n";
        }
        res.status = 200;
        res.body = "";
    });

    srv.Get("/", [this](const httplib::Request&, httplib::Response& res) {
        res.status = 200;
        res.set_content(buildStatusPage(), "text/html; charset=utf-8");
    });
    srv.Get("/assets/logo.png", [this](const httplib::Request&, httplib::Response& res) {
        if (logoBytes_.empty()) {
            res.status = 404;
            res.body = "";
            return;
        }
        res.status = 200;
        res.set_content(reinterpret_cast<const char*>(logoBytes_.data()), logoBytes_.size(), "image/png");
    });

    auto adminCheck = [this](const httplib::Request& req, httplib::Response& res) -> bool {
        if (!config_.adminKey.empty()) {
            std::string key = req.get_header_value("X-Admin-Key");
            if (key.empty()) {
                sendError(res, 401, "缺少 X-Admin-Key 请求头");
                return false;
            }
            if (key != config_.adminKey) {
                sendError(res, 403, "管理员密钥不正确");
                return false;
            }
            return true;
        }
        std::string addr = req.remote_addr;
        bool loopback = addr == "127.0.0.1" || addr == "::1" || addr == "::ffff:127.0.0.1" || addr == "localhost";
        if (!loopback) {
            sendError(res, 403, "未配置 adminKey 时仅允许本机回环访问管理接口");
            return false;
        }
        return true;
    };

    srv.Get("/api/admin/status", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        ojson j = ojson::object();
        j["ok"] = true;
        j["name"] = "Millennium Server";
        j["version"] = "0.1.0";
        j["gameVersion"] = config_.gameVersion;
        j["authCurrentVersion"] = config_.authCurrentVersion;
        j["port"] = boundPort_;
        j["accounts"] = static_cast<int64_t>(storage_.listAccounts().size());
        ojson protos = ojson::array();
        for (int id : supportedProtocols()) protos.push_back(id);
        j["protocols"] = protos;
        sendJson(res, 200, j);
    });

    srv.Get("/api/admin/accounts", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        ojson accounts = ojson::array();
        for (const auto& a : storage_.listAccounts()) {
            ojson o = ojson::object();
            o["serverId"] = a.serverId;
            o["publisherAccountId"] = a.publisherAccountId;
            if (a.nickname) o["nickname"] = *a.nickname;
            o["level"] = a.level;
            accounts.push_back(o);
        }
        ojson j = ojson::object();
        j["ok"] = true;
        j["accounts"] = accounts;
        sendJson(res, 200, j);
    });

    srv.Get("/api/admin/accounts/:id", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        if (segs.size() < 4 || !parseInt64(segs[3], id) || id <= 0) {
            sendError(res, 400, "无效的账号 ID");
            return;
        }
        auto acc = storage_.accountById(id);
        if (!acc) {
            sendError(res, 404, "账号不存在");
            return;
        }
        int64_t now = unixNow();
        CurrencyRow row = storage_.getCurrency(id, now);
        ensureCurrencyDefaults(row, now);
        ojson j = ojson::object();
        j["ok"] = true;
        j["account"] = accountDBJson(*acc);
        j["currency"] = accountCurrencyDBJson(acc->level, row, now);
        j["forcedFlags"] = acc->forcedFlags;
        ojson mails = ojson::array();
        for (const auto& m : storage_.listMails(id, true)) mails.push_back(mailDBJson(m));
        j["mails"] = mails;
        ojson items = ojson::array();
        for (const auto& r : storage_.listItems(id)) items.push_back(itemDBJson(r));
        j["items"] = items;
        ojson equipment = ojson::array();
        for (const auto& r : storage_.listEquipment(id)) equipment.push_back(equipmentDBJson(r));
        j["equipment"] = equipment;
        ojson characters = ojson::array();
        for (const auto& r : storage_.listCharacters(id)) characters.push_back(characterDBJson(r));
        j["characters"] = characters;
        ojson lobbies = ojson::array();
        for (int64_t lid : storage_.listMemoryLobbies(id)) lobbies.push_back(lid);
        j["memoryLobbyIds"] = lobbies;
        sendJson(res, 200, j);
    });

    srv.Post("/api/admin/accounts/:id/mail", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        if (segs.size() < 5 || !parseInt64(segs[3], id) || id <= 0) {
            sendError(res, 400, "无效的账号 ID");
            return;
        }
        auto acc = storage_.accountById(id);
        if (!acc) {
            sendError(res, 404, "账号不存在");
            return;
        }
        json body;
        if (!parseBodyJson(req, body)) {
            sendError(res, 400, "请求体必须是 JSON 对象");
            return;
        }
        int64_t now = unixNow();
        MailRow m;
        m.accountId = id;
        m.type = bodyInt(body, "type", 0);
        m.uniqueId = body.contains("uniqueId") ? bodyInt(body, "uniqueId", -1) : -1;
        m.sender = (body.contains("sender") && body["sender"].is_string()) ? body["sender"].get<std::string>() : "Arona";
        m.comment = (body.contains("comment") && body["comment"].is_string()) ? body["comment"].get<std::string>() : "";
        m.sendDate = body.contains("sendDate") ? parseDateValue(body["sendDate"], now) : now;
        if (m.sendDate <= 0) m.sendDate = now;
        m.expireDate = body.contains("expireDate") ? parseDateValue(body["expireDate"], now + 30 * 86400) : now + 30 * 86400;
        m.isSemi = bodyBool(body, "isSemi", false);
        m.isCash = bodyBool(body, "isCash", false);
        if (body.contains("orderId")) {
            int64_t v = 0;
            if (parseInt64(body["orderId"], v)) m.orderId = v;
        }
        if (body.contains("productId")) {
            int64_t v = 0;
            if (parseInt64(body["productId"], v)) m.productId = v;
        }
        if (body.contains("parcels") && body["parcels"].is_array()) {
            m.parcelInfosJson = serializeParcelRequests(parseParcelRequests(body["parcels"].dump()));
        }
        if (storage_.insertMail(m) == 0) {
            sendError(res, 500, "写入邮件失败");
            return;
        }
        storage_.setNewMailPending(id, true);
        ojson resp = ojson::object();
        resp["ok"] = true;
        resp["mail"] = mailDBJson(m);
        sendJson(res, 200, resp);
    });

    srv.Post("/api/admin/accounts/:id/currency", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        if (segs.size() < 5 || !parseInt64(segs[3], id) || id <= 0) {
            sendError(res, 400, "无效的账号 ID");
            return;
        }
        auto acc = storage_.accountById(id);
        if (!acc) {
            sendError(res, 404, "账号不存在");
            return;
        }
        json body;
        if (!parseBodyJson(req, body)) {
            sendError(res, 400, "请求体必须是 JSON 对象");
            return;
        }
        int64_t now = unixNow();
        CurrencyRow row = storage_.getCurrency(id, now);
        ensureCurrencyDefaults(row, now);

        auto addCurrency = [&](const json& typeVal, int64_t amount) -> bool {
            auto ct = parseCurrencyType(typeVal);
            if (!ct) return false;
            int cid = *ct;
            if (cid == kCurrencyGem) cid = kCurrencyGemPaid;
            if (currencyTypeName(cid).empty()) return false;
            row.currency[cid] += amount;
            for (int k : currencyUpdateTimeKeyIds()) {
                if (k == cid) {
                    row.updateTime[cid] = now;
                    break;
                }
            }
            return true;
        };

        if (body.contains("currency") && body["currency"].is_object()) {
            for (auto it = body["currency"].begin(); it != body["currency"].end(); ++it) {
                int64_t amount = 0;
                if (!parseInt64(it.value(), amount)) continue;
                addCurrency(json(it.key()), amount);
            }
        } else if (body.contains("currencyType")) {
            int64_t amount = bodyInt(body, "amount", 0);
            if (!addCurrency(body["currencyType"], amount)) {
                sendError(res, 400, "无法识别的货币类型");
                return;
            }
        } else {
            sendError(res, 400, "缺少 currency 或 currencyType");
            return;
        }

        row.currency[kCurrencyGem] = row.currency[kCurrencyGemPaid] + row.currency[kCurrencyGemBonus];
        row.updateTime[kCurrencyGem] = now;
        storage_.saveCurrency(id, row);
        ojson r = ojson::object();
        r["ok"] = true;
        r["accountCurrencyDB"] = accountCurrencyDBJson(acc->level, row, now);
        sendJson(res, 200, r);
    });

    srv.Post("/api/admin/accounts/:id/items", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        if (segs.size() < 5 || !parseInt64(segs[3], id) || id <= 0) {
            sendError(res, 400, "无效的账号 ID");
            return;
        }
        auto acc = storage_.accountById(id);
        if (!acc) {
            sendError(res, 404, "账号不存在");
            return;
        }
        json body;
        if (!parseBodyJson(req, body)) {
            sendError(res, 400, "请求体必须是 JSON 对象");
            return;
        }
        std::vector<ParcelRequest> parcels;
        if (body.contains("items") && body["items"].is_array()) {
            parcels = parseParcelRequests(body["items"].dump());
        } else if (body.contains("uniqueId") || body.contains("id")) {
            ParcelRequest pr;
            pr.type = kParcelItem;
            if (body.contains("parcelType")) {
                auto t = parseParcelType(body["parcelType"]);
                if (!t) {
                    sendError(res, 400, "无法识别的奖励类型");
                    return;
                }
                pr.type = *t;
            }
            pr.id = body.contains("uniqueId") ? bodyInt(body, "uniqueId", 0) : bodyInt(body, "id", 0);
            pr.amount = bodyInt(body, "amount", 1);
            parcels.push_back(pr);
        } else {
            sendError(res, 400, "缺少 items 或 uniqueId");
            return;
        }
        ojson result = settleParcels(storage_, id, parcels, unixNow());
        ojson r = ojson::object();
        r["ok"] = true;
        r["result"] = result;
        sendJson(res, 200, r);
    });

    srv.Post("/api/admin/accounts/:id/flags", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        if (segs.size() < 5 || !parseInt64(segs[3], id) || id <= 0) {
            sendError(res, 400, "无效的账号 ID");
            return;
        }
        auto acc = storage_.accountById(id);
        if (!acc) {
            sendError(res, 404, "账号不存在");
            return;
        }
        json body;
        if (!parseBodyJson(req, body)) {
            sendError(res, 400, "请求体必须是 JSON 对象");
            return;
        }
        AccountRow row = *acc;
        if (body.contains("flags")) {
            row.forcedFlags = bodyInt(body, "flags", row.forcedFlags);
        } else if (body.contains("forcedFlags")) {
            row.forcedFlags = bodyInt(body, "forcedFlags", row.forcedFlags);
        } else if (body.contains("add")) {
            row.forcedFlags |= bodyInt(body, "add", 0);
        } else {
            sendError(res, 400, "缺少 flags 或 add");
            return;
        }
        storage_.saveAccount(row);
        ojson r = ojson::object();
        r["ok"] = true;
        r["forcedFlags"] = row.forcedFlags;
        sendJson(res, 200, r);
    });

    srv.Post("/api/admin/accounts/:id/revoke-session", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        if (segs.size() < 5 || !parseInt64(segs[3], id) || id <= 0) {
            sendError(res, 400, "无效的账号 ID");
            return;
        }
        if (!storage_.accountById(id)) {
            sendError(res, 404, "账号不存在");
            return;
        }
        storage_.deleteSession(id);
        ojson r = ojson::object();
        r["ok"] = true;
        sendJson(res, 200, r);
    });

    srv.Post("/api/admin/accounts/:id/reset", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        if (segs.size() < 5 || !parseInt64(segs[3], id) || id <= 0) {
            sendError(res, 400, "无效的账号 ID");
            return;
        }
        if (!storage_.accountById(id)) {
            sendError(res, 404, "账号不存在");
            return;
        }
        storage_.resetAccount(id, unixNow());
        ojson r = ojson::object();
        r["ok"] = true;
        sendJson(res, 200, r);
    });

    srv.Delete("/api/admin/accounts/:id/mails/:mailId", [this, adminCheck](const httplib::Request& req, httplib::Response& res) {
        if (!adminCheck(req, res)) return;
        auto segs = splitPath(req.path);
        int64_t id = 0;
        int64_t mailId = 0;
        if (segs.size() < 6 || !parseInt64(segs[3], id) || !parseInt64(segs[5], mailId) || id <= 0) {
            sendError(res, 400, "无效的账号或邮件 ID");
            return;
        }
        if (!storage_.accountById(id)) {
            sendError(res, 404, "账号不存在");
            return;
        }
        storage_.deleteMail(id, mailId);
        ojson r = ojson::object();
        r["ok"] = true;
        sendJson(res, 200, r);
    });
}

} // namespace millennium
