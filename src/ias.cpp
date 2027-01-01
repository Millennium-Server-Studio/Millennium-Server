#include "ias.hpp"

#include <mutex>
#include <string>
#include <vector>

#include <cpp-httplib/httplib.h>

#include "util.hpp"

namespace millennium {

namespace {

constexpr const char* kLocalSessionType = "STEAM";
constexpr const char* kLocalSessionUserId = "76561198676230977";
constexpr const char* kUid = "1538019770";
constexpr const char* kSteamGuid = "20790000042575535";
constexpr const char* kGid = "2079";

constexpr const char* kJsonType = "application/json; charset=utf-8";

std::mutex g_sessionMutex;
std::string g_webToken;
std::string g_ticket;

// 官方会话令牌格式：ias:{wt|t|gt}:{毫秒}:{uid}@{标准GUID}@STEAM:ANA
std::string makeIasToken(const char* kind, const std::string& uid) {
    long long ms = static_cast<long long>(unixNow()) * 1000LL;
    return std::string("ias:") + kind + ":" + std::to_string(ms) + ":" + uid +
           "@" + randomGuid() + "@" + kLocalSessionType + ":ANA";
}

std::string hexGuid() {
    std::string g = randomGuid();
    std::string out;
    out.reserve(32);
    for (char c : g) {
        if (c != '-') out.push_back(c);
    }
    return out;
}

void ensureSession() {
    std::lock_guard<std::mutex> lock(g_sessionMutex);
    if (g_webToken.empty()) {
        g_webToken = makeIasToken("wt", "755536787");
        g_ticket = makeIasToken("t", kUid);
    }
}

// 生成一套全新的会话（web_token + 对应 ticket）。
void resetSession() {
    std::lock_guard<std::mutex> lock(g_sessionMutex);
    g_webToken = makeIasToken("wt", "755536787");
    g_ticket = makeIasToken("t", kUid);
}

// 若客户端带来了 web_token（header/query/body 任一），沿用它作为当前会话，
// 避免客户端本地缓存的旧 token 与服务端不一致导致 5001 循环。
void adoptClientWebToken(const std::string& token) {
    if (token.empty()) return;
    std::lock_guard<std::mutex> lock(g_sessionMutex);
    if (g_webToken == token) return;
    g_webToken = token;
    g_ticket = makeIasToken("t", kUid);
}

std::string webToken() {
    ensureSession();
    std::lock_guard<std::mutex> lock(g_sessionMutex);
    return g_webToken;
}

std::string ticket() {
    ensureSession();
    std::lock_guard<std::mutex> lock(g_sessionMutex);
    return g_ticket;
}

// 从请求里取客户端带来的 web_token（header / query / body 任一），没有则返回空串。
std::string clientWebToken(const httplib::Request& req) {
    std::string t = req.get_header_value("x-ias-web-token");
    if (!t.empty()) return t;
    t = req.get_param_value("web_token");
    if (!t.empty()) return t;
    t = req.get_param_value("webToken");
    if (!t.empty()) return t;
    try {
        json body = json::parse(req.body);
        if (body.is_object()) {
            for (const char* k : {"web_token", "webToken", "InWebToken"}) {
                if (body.contains(k) && body[k].is_string()) {
                    std::string v = body[k].get<std::string>();
                    if (!v.empty()) return v;
                }
            }
        }
    } catch (...) {
    }
    return "";
}

std::string gameToken() {
    ensureSession();
    // 格式对齐官方：ias:gt:{毫秒时间戳}:{uid}@{标准GUID(带连字符)}@{平台}:ANA
    return makeIasToken("gt", kUid);
}

ojson arr() { return ojson::array(); }

ojson baseFields() {
    ojson j = ojson::object();
    // error_code / errorCode 用数字 0：客户端 SDK 对 error_code 做严格 === 0 判断，
    // 若返回字符串 "0" 会被判为失败（catch-all 也会走到这里）。
    j["errorCode"] = 0;
    j["error_code"] = 0;
    j["errorText"] = "";
    j["error_text"] = "";
    j["errorDetail"] = "";
    j["error_detail"] = "";
    j["status"] = "success";
    j["statusCode"] = 200;
    j["status_code"] = 200;
    j["responseHandleCode"] = 0;
    j["response_handle_code"] = 0;
    j["code"] = "0";
    j["message"] = "";
    return j;
}

ojson linkEntry(bool isPrimary) {
    ojson link = ojson::object();
    link["isPrimary"] = isPrimary;
    link["platformType"] = kLocalSessionType;
    link["platformUserId"] = kLocalSessionUserId;
    link["guid"] = kSteamGuid;
    link["platform_type"] = kLocalSessionType;
    link["platform_user_id"] = kLocalSessionUserId;
    link["is_primary"] = isPrimary;
    // 官方 primary_platform_at 是毫秒数字，不是字符串。
    long long ppa = 1790483648000LL;
    link["primaryPlatformAt"] = ppa;
    link["primary_platform_at"] = ppa;
    ojson gameData = ojson::object();
    gameData["guid"] = kSteamGuid;
    gameData["name"] = "";
    gameData["level"] = 0;
    gameData["date_last_login"] = "2026-06-04T17:31:01Z";
    gameData["dateLastLogin"] = "2026-06-04T17:31:01Z";
    gameData["last_login_date"] = "2026-06-04T17:31:01Z";
    gameData["lastLoginDate"] = "2026-06-04T17:31:01Z";
    gameData["attribute"] = arr();
    gameData["attributes"] = arr();
    link["game_data"] = gameData;
    link["gameData"] = gameData;
    return link;
}

ojson loginLinkResponse() {
    // 官方 /v2/login/link 响应是极简三字段，gamescale 原生 SDK 严格解析，多余字段会导致
    // 它判定 "web_token field is missing"（81010001 IAS_DATA_MISMATCH_WEBTOKEN）。
    ojson j = ojson::object();
    j["web_token"] = webToken();
    j["local_session_type"] = "arena";
    j["local_session_user_id"] = kLocalSessionUserId;
    return j;
}

ojson primaryLinkResponse(bool isPrimary = true) {
    ojson j = ojson::object();
    j["code"] = 0;
    j["statusCode"] = 200;
    j["status_code"] = 200;
    j["message"] = "";
    j["name"] = "";
    j["trace_id"] = "millennium-trace:" + hexGuid();
    j["token"] = webToken();
    j["token_type"] = "Bearer";
    j["primary_platform_type"] = kLocalSessionType;
    j["primary_platform_user_id"] = kLocalSessionUserId;
    j["primary_platform_guid"] = kSteamGuid;
    j["guid"] = kSteamGuid;
    j["ticket"] = ticket();
    j["web_token"] = webToken();
    j["local_session_user_id"] = kLocalSessionUserId;
    j["local_session_type"] = kLocalSessionType;
    ojson links = arr();
    links.push_back(linkEntry(isPrimary));
    j["links"] = links;
    return j;
}

// 判断 primary/link 的请求是否属于 FetchPrimaryLink 负载：
// 含 gid 且不含 web_token / link_platform_token / link_platform_type 等会话字段。
bool isFetchPrimaryLinkPayload(const std::string& body) {
    try {
        json b = json::parse(body);
        if (!b.is_object()) return false;
        if (!b.contains("gid")) return false;
        for (const char* k : {"web_token", "webToken", "InWebToken", "link_platform_token", "link_platform_type"}) {
            if (b.contains(k)) return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

ojson gameTokenResponse() {
    ojson j = ojson::object();
    j["errorCode"] = 0;
    j["error_code"] = 0;
    j["errorText"] = "";
    j["error_text"] = "";
    j["errorDetail"] = "";
    j["error_detail"] = "";
    j["status"] = "success";
    j["statusCode"] = 200;
    j["status_code"] = 200;
    j["code"] = "0";
    j["message"] = "";
    j["uid"] = kUid;
    j["gid"] = kGid;
    j["guid"] = kSteamGuid;
    std::string gt = gameToken();
    j["game_token"] = gt;
    j["gameToken"] = gt;
    j["access_token"] = gt;
    j["accessToken"] = gt;
    j["access_token_type"] = "game_token";
    j["accessTokenType"] = "game_token";
    return j;
}

void sendJson(httplib::Response& res, const ojson& body) {
    res.status = 200;
    res.set_content(body.dump(), kJsonType);
}

using Handler = httplib::Server::Handler;

void add(httplib::Server& srv, const std::vector<std::string>& patterns, const Handler& handler, bool get, bool post) {
    for (const auto& p : patterns) {
        if (get) srv.Get(p, handler);
        if (post) srv.Post(p, handler);
    }
}

const std::vector<std::string> envs = {"live", "pre", "alpha", "qa"};

std::vector<std::string> issueGameTokenPatterns() {
    std::vector<std::string> out;
    for (int v = 1; v <= 3; ++v) out.push_back("/v" + std::to_string(v) + "/issue/game-token/by-ticket");
    for (const auto& env : envs) {
        for (int v = 1; v <= 3; ++v) {
            out.push_back("/ias/" + env + "/public/v" + std::to_string(v) + "/issue/game-token/by-ticket");
        }
    }
    return out;
}

} // namespace

void registerIasRoutes(httplib::Server& srv, const Config& config) {
    (void)config;

    Handler loginLink = [](const httplib::Request& req, httplib::Response& res) {
        // 若客户端持久化了 web_token 并带回来，沿用它（不重铸），避免本地 token 与服务端
        // 不一致导致的 5001 循环；没带才新建。ticket 始终重新生成保持新鲜。
        std::string incoming = clientWebToken(req);
        if (!incoming.empty()) {
            adoptClientWebToken(incoming);
            std::cout << "[ias] login/link web_token=present adopted" << std::endl;
        } else {
            resetSession();
            std::cout << "[ias] login/link web_token=absent reset" << std::endl;
        }
        sendJson(res, loginLinkResponse());
    };
    add(srv,
        {"/v2/login/link", "/ias/login/link", "/ias/live/public/v2/login/link",
         "/ias/pre/public/v2/login/link", "/ias/alpha/public/v2/login/link", "/ias/qa/public/v2/login/link"},
        loginLink, false, true);

    Handler issueTicket = [](const httplib::Request& req, httplib::Response& res) {
        std::string incoming = clientWebToken(req);
        if (!incoming.empty()) adoptClientWebToken(incoming);
        // 官方 /v3/issue/ticket/by-web-token 响应是极简 {ticket}，gamescale 严格解析。
        ojson j = ojson::object();
        j["ticket"] = ticket();
        sendJson(res, j);
    };
    add(srv,
        {"/v3/issue/ticket/by-web-token", "/ias/live/public/v3/issue/ticket/by-web-token",
         "/ias/pre/public/v3/issue/ticket/by-web-token", "/ias/alpha/public/v3/issue/ticket/by-web-token",
         "/ias/qa/public/v3/issue/ticket/by-web-token"},
        issueTicket, true, true);

    Handler issueGameToken = [](const httplib::Request& req, httplib::Response& res) {
        // 诊断：客户端带回来的 ticket 是否与当前会话一致（只比较，不打印值）。
        std::string t = req.get_header_value("x-ias-ticket");
        std::string cur = ticket();
        std::cout << "[ias] issue/game-token ticket=" << (t.empty() ? "absent" : (t == cur ? "match" : "MISMATCH"))
                  << std::endl;
        sendJson(res, gameTokenResponse());
    };
    add(srv, issueGameTokenPatterns(), issueGameToken, true, true);

    Handler primary = [](const httplib::Request& req, httplib::Response& res) {
        // FetchPrimaryLink（POST，带 gid、无会话字段）必须返回 isPrimary=false，让客户端走
        // SetPrimaryLink 分支；其余（get_primary_link / UpdatePrimaryLink）保持 true。
        bool fetch = isFetchPrimaryLinkPayload(req.body);
        std::cout << "[ias] primary isFetchPrimaryLink=" << (fetch ? "true" : "false")
                  << " bodyLen=" << req.body.size() << std::endl;
        sendJson(res, primaryLinkResponse(!fetch));
    };
    std::vector<std::string> primaryPatterns = {"/v1/link/account/platform/primary"};
    for (const auto& env : envs) {
        primaryPatterns.push_back("/ias/" + env + "/public/v1/link/account/platform/primary");
    }
    primaryPatterns.push_back("/ims/public/v1/link/account/platform/primary");
    primaryPatterns.push_back("/ims/public/v1/v1/link/account/platform/primary");
    primaryPatterns.push_back("/ims/pre/public/v1/link/account/platform/primary");
    primaryPatterns.push_back("/ims/pre/public/v1/v1/link/account/platform/primary");
    // 国际版客户端（1.96）实际请求的路径：/ims/v1/link/account/platform/primary
    primaryPatterns.push_back("/ims/v1/link/account/platform/primary");
    primaryPatterns.push_back("/ims/qa/public/v1/link/account/platform/primary");
    primaryPatterns.push_back("/ims/qa/public/v1/v1/link/account/platform/primary");
    primaryPatterns.push_back("/ims/alpha/public/v1/link/account/platform/primary");
    primaryPatterns.push_back("/ims/alpha/public/v1/v1/link/account/platform/primary");
    add(srv, primaryPatterns, primary, true, true);

    // gamescale 原生 SDK 走 loopback 后，get_primary_link 直接 GET 裸 base（如 /ims）。
    // 把这些裸 ims/ias base 路径的 GET 也交给 primary 处理。
    std::vector<std::string> imsBaseGetPaths = {
        "/ims", "/ims/v1", "/ims/v1/link", "/ims/v1/link/account",
        "/ims/v1/link/account/platform", "/ims/live", "/ims/live/public",
        "/ias", "/ias/live", "/ias/live/public"};
    for (const auto& p : imsBaseGetPaths) srv.Get(p, primary);

    Handler verifyToken = [](const httplib::Request&, httplib::Response& res) {
        ojson j = baseFields();
        j["uid"] = kUid;
        sendJson(res, j);
    };
    std::vector<std::string> verifyPatterns = {"/v1/verify/game-token"};
    for (const auto& env : envs) verifyPatterns.push_back("/ias/" + env + "/public/v1/verify/game-token");
    add(srv, verifyPatterns, verifyToken, true, true);

    // Issue web ticket / link ticket: mint a fresh ticket-like string each call.
    Handler webTicket = [](const httplib::Request&, httplib::Response& res) {
        std::string wt = "millennium-web-ticket:" + hexGuid();
        ojson j = baseFields();
        j["web_ticket"] = wt;
        j["webTicket"] = wt;
        j["ticket"] = wt;
        sendJson(res, j);
    };
    std::vector<std::string> webTicketPatterns;
    for (int v = 1; v <= 3; ++v) webTicketPatterns.push_back("/v" + std::to_string(v) + "/issue/web-ticket/by-game-token");
    for (const auto& env : envs) {
        for (int v = 1; v <= 3; ++v) webTicketPatterns.push_back("/ias/" + env + "/public/v" + std::to_string(v) + "/issue/web-ticket/by-game-token");
    }
    add(srv, webTicketPatterns, webTicket, true, true);

    Handler linkTicket = [](const httplib::Request&, httplib::Response& res) {
        std::string t = "millennium-link-ticket:" + hexGuid();
        ojson j = ojson::object();
        j["status"] = "success";
        j["statusCode"] = 200;
        j["status_code"] = 200;
        j["responseHandleCode"] = 0;
        j["response_handle_code"] = 0;
        j["code"] = "0";
        j["message"] = "";
        j["link_ticket"] = t;
        j["linkTicket"] = t;
        j["ticket"] = t;
        sendJson(res, j);
    };
    std::vector<std::string> linkTicketPatterns = {"/v1/issue/link-ticket", "/v2/issue/link-ticket"};
    for (const auto& env : envs) {
        linkTicketPatterns.push_back("/ias/" + env + "/public/v1/issue/link-ticket");
        linkTicketPatterns.push_back("/ias/" + env + "/public/v2/issue/link-ticket");
    }
    add(srv, linkTicketPatterns, linkTicket, true, true);

    // user-meta and consent endpoints share an empty, successful shape.
    Handler emptyMeta = [](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["status"] = "success";
        j["statusCode"] = 200;
        j["status_code"] = 200;
        j["code"] = 0;
        j["message"] = "";
        j["is_valid"] = true;
        j["isValid"] = true;
        j["userMetaArray"] = arr();
        j["user_meta_array"] = arr();
        sendJson(res, j);
    };
    std::vector<std::string> userMetaPatterns = {
        "/user-meta/game/user-info", "/user-meta/last-login", "/user-meta/last-login/account",
        "/user-meta/last-login/guid", "/ias/live/public/user-meta/game/user-info",
        "/ias/live/public/user-meta/last-login", "/ias/live/public/user-meta/last-login/account",
        "/ias/live/public/user-meta/last-login/guid"};
    add(srv, userMetaPatterns, emptyMeta, true, true);

    Handler consent = [](const httplib::Request&, httplib::Response& res) {
        std::string nowMs = std::to_string(unixNow() * 1000);
        ojson j = ojson::object();
        j["status"] = "success";
        j["statusCode"] = 200;
        j["status_code"] = 200;
        j["code"] = 0;
        j["message"] = "";
        j["agreement_status"] = "AGREED";
        j["agreementStatus"] = "AGREED";
        j["agreed_at"] = nowMs;
        j["agreedAt"] = nowMs;
        sendJson(res, j);
    };
    std::vector<std::string> consentPatterns = {"/contents/consent-popup", "/ias/live/public/contents/consent-popup"};
    add(srv, consentPatterns, consent, true, true);

    // gamescale 原生 SDK 被改写到 loopback 后，会把 IAS 各动作直接 POST 到裸 base
    // （如 /ias/live/public），不再带 /v2/login/link 等子路径，动作靠请求体字段区分：
    //   link_platform_token/type -> login/link；web_token -> issue/ticket；ticket -> game-token。
    Handler iasBaseDispatch = [](const httplib::Request& req, httplib::Response& res) {
        const std::string& b = req.body;
        bool hasLink = b.find("link_platform_token") != std::string::npos ||
                       b.find("link_platform_type") != std::string::npos;
        std::string wtHdr = req.get_header_value("x-ias-web-token");
        bool hasWebToken = !wtHdr.empty() || b.find("web_token") != std::string::npos ||
                           b.find("webToken") != std::string::npos;
        bool hasTicket = b.find("ticket") != std::string::npos ||
                         !req.get_header_value("x-ias-ticket").empty();
        std::cout << "[ias][base] " << req.path << " link=" << hasLink
                  << " wt=" << hasWebToken << " ticket=" << hasTicket << std::endl;
        if (hasLink) {
            std::string incoming = clientWebToken(req);
            if (!incoming.empty()) adoptClientWebToken(incoming); else resetSession();
            sendJson(res, loginLinkResponse());
            return;
        }
        if (hasTicket && !hasWebToken) {
            sendJson(res, gameTokenResponse());
            return;
        }
        if (hasWebToken) {
            std::string incoming = clientWebToken(req);
            if (!incoming.empty()) adoptClientWebToken(incoming);
            ojson j = ojson::object();
            j["ticket"] = ticket();
            sendJson(res, j);
            return;
        }
        sendJson(res, baseFields());
    };
    std::vector<std::string> iasBasePaths = {
        "/ias", "/ias/live", "/ias/live/public", "/ias/pre/public", "/ias/alpha/public", "/ias/qa/public",
        "/ims", "/ims/v1", "/ims/v1/link", "/ims/v1/link/account",
        "/ims/v1/link/account/platform", "/ims/v1/link/account/platform/primary"};
    for (const auto& p : iasBasePaths) srv.Post(p, iasBaseDispatch);

    // Catch-all for any remaining IAS/IMS path the client probes.
    Handler catchAll = [](const httplib::Request& req, httplib::Response& res) {
        std::string body = req.body.substr(0, 600);
        std::cout << "[ias][catchall] " << req.method << " " << req.path
                  << " bodyLen=" << req.body.size() << " body=" << body << std::endl;
        std::string wt = req.get_header_value("x-ias-web-token");
        std::string auth = req.get_header_value("authorization");
        std::cout << "[ias][catchall] hdr wt=" << (wt.empty() ? "-" : wt.substr(0, 40))
                  << " auth=" << (auth.empty() ? "-" : auth.substr(0, 40)) << std::endl;
        ojson j = baseFields();
        sendJson(res, j);
    };
    srv.Get(R"(/ias/[^/]*/.*)", catchAll);
    srv.Post(R"(/ias/[^/]*/.*)", catchAll);
    srv.Get(R"(/ims/[^/]*/.*)", catchAll);
    srv.Post(R"(/ims/[^/]*/.*)", catchAll);
}

} // namespace millennium
