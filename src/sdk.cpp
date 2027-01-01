#include "sdk.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <string>

#include <cpp-httplib/httplib.h>

#include "util.hpp"

namespace millennium {

namespace {

constexpr const char* kJsonType = "application/json; charset=utf-8";

void sendJson(httplib::Response& res, const ojson& body) {
    res.status = 200;
    res.set_content(body.dump(), kJsonType);
}

// ISO-8601 UTC timestamp with millisecond precision, e.g. 2027-01-01T07:13:00.123Z.
std::string utcIsoNowMs() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()).count();
    auto secs = ms / 1000;
    auto millis = ms % 1000;
    std::time_t t = static_cast<std::time_t>(secs);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                  tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
                  static_cast<int>(millis));
    return std::string(buf);
}

ojson configResult(const std::string& key) {
    int64_t nowMs = unixNow() * 1000;
    ojson result = ojson::object();
    if (key == "na_time_sync") {
        result["datetime"] = utcIsoNowMs();
        result["timestamp"] = nowMs;
        result["timestampMs"] = nowMs;
        result["timestampSec"] = unixNow();
        result["serverTime"] = nowMs;
        result["server_time"] = nowMs;
        result["currentTime"] = nowMs;
        result["current_time"] = nowMs;
        result["time"] = nowMs;
    } else if (key == "na_grclist_query") {
        result["list"] = ojson::array();
        result["grcList"] = ojson::array();
    }
    return result;
}

ojson configEnvelope(const std::string& key) {
    ojson j = ojson::object();
    j["errorCode"] = 0;
    j["errorText"] = "Success";
    j["errorDetail"] = "";
    j["result"] = configResult(key);
    return j;
}

std::string lastPathSegment(const std::string& path) {
    auto pos = path.find_last_of('/');
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

} // namespace

void registerSdkRoutes(httplib::Server& srv, const Config& config) {
    (void)config;

    // config.na.nexon.com/v2/configurations/<key> and the SDK's root-level /na_* fallbacks.
    auto configHandler = [](const httplib::Request& req, httplib::Response& res) {
        std::string key;
        if (req.matches.size() > 1) {
            key = req.matches[1].str();
        } else {
            key = lastPathSegment(req.path);
        }
        sendJson(res, configEnvelope(key));
    };
    srv.Get(R"(/v2/configurations/([^/]+))", configHandler);
    srv.Post(R"(/v2/configurations/([^/]+))", configHandler);
    srv.Get(R"(/(na_[^/]+))", configHandler);
    srv.Post(R"(/(na_[^/]+))", configHandler);

    // gtable.inface.nexon.com/gid/<gid>.json
    srv.Get(R"(/gid/([^/]+)\.json)", [](const httplib::Request& req, httplib::Response& res) {
        std::string gid = req.matches.size() > 1 ? req.matches[1].str() : std::string("2079");
        int64_t toyServiceId = 2079;
        if (!gid.empty()) {
            int64_t parsed = 0;
            if (parseInt64(json(gid), parsed)) toyServiceId = parsed;
        }
        ojson j = ojson::object();
        j["ToyServiceId"] = toyServiceId;
        j["ArenaProductId"] = 59754;
        j["PortalGameCode"] = "1000158";
        j["KrpcGameCode"] = 74280;
        j["NaServiceId"] = 1050768977LL;
        j["ProjectId"] = "d8e6e343";
        j["Guid"] = "guid";
        j["StrEnvType"] = "LIVE";
        j["GameReleaseStatus"] = "released";
        j["GameNameKo"] = "블루 아카이브";
        j["GameNameEn"] = "Blue Archive";
        j["Gid"] = gid;
        ojson modified = ojson::object();
        modified["ModifyDate"] = "2024-10-10T00:00:00";
        modified["AdminNo"] = 441;
        j["LastModified"] = modified;
        ojson created = ojson::object();
        created["CreateDate"] = "2022-10-28T00:00:00";
        created["AdminNo"] = 2;
        j["Created"] = created;
        sendJson(res, j);
    });

    // gamescale 平台配置：platform.gamescale.nexon.com/pcc/gid[/<gid>.json]。
    // gamescale.core.dll 被改写到本机后，SDK 会直接请求 /pcc/gid（或带 .json 后缀）。
    auto pccHandler = [](const httplib::Request& req, httplib::Response& res) {
        std::string gid = "2079";
        if (req.matches.size() > 1 && !req.matches[1].str().empty()) gid = req.matches[1].str();
        ojson j = ojson::object();
        j["toy_service_id"] = 2079;
        j["arena_product_id"] = 59754;
        j["game_client_id"] = nullptr;
        j["portal_game_code"] = "1000158";
        j["krpc_game_code"] = 74280;
        j["jppc_game_code"] = nullptr;
        j["na_service_id"] = 1050768977LL;
        j["na_region_host"] = nullptr;
        j["krpc_service_code"] = nullptr;
        j["eve_gameinfo_id"] = nullptr;
        j["twitch_game_id"] = "1571205119";
        j["chzzk_game_id"] = "Blue_Archive";
        j["project_id"] = "d8e6e343";
        j["guss_service_code"] = nullptr;
        j["guid"] = "guid";
        j["world_id"] = nullptr;
        j["gcid"] = nullptr;
        j["krpc_member_access_code"] = "2000088010";
        j["jppc_gm"] = nullptr;
        j["google_oauth_billing_client_redirect_uri"] = nullptr;
        j["krpc_product_type"] = nullptr;
        j["jppc_product_type"] = nullptr;
        j["coin_type"] = nullptr;
        j["alltem_code"] = "bluearchive";
        j["nisms_code"] = nullptr;
        j["nxshop_code"] = nullptr;
        j["google_oauth_billing_client_id"] = nullptr;
        j["google_oauth_billing_client_secret"] = nullptr;
        j["arena_service_code"] = nullptr;
        j["str_env_type"] = "LIVE";
        j["game_release_status"] = "released";
        j["nemo_service_id"] = nullptr;
        j["game_name_ko"] = "블루 아카이브";
        j["game_name_en"] = "Blue Archive";
        j["gid"] = gid;
        ojson modified = ojson::object();
        modified["modify_date"] = "2026-02-26T10:07:48.478Z";
        modified["admin_no"] = 333;
        j["last_modified"] = modified;
        ojson created = ojson::object();
        created["create_date"] = "2021-10-28T07:35:22.366Z";
        created["admin_no"] = 2;
        j["created"] = created;
        j["krpc_alltem_code"] = "bluearchive";
        sendJson(res, j);
    };
    // 覆盖 SDK 可能的几种拼法：/pcc/gid、/pcc/gid/2079、/pcc/gid/2079.json。
    srv.Get("/pcc/gid", pccHandler);
    srv.Get(R"(/pcc/gid/([^/.]+))", pccHandler);
    srv.Get(R"(/pcc/gid/([^/.]+)\.json)", pccHandler);

    // store.steampowered.com/api/appdetails?appids=<id> — the client reads is_free
    // and the release date to decide the shop currency.
    srv.Get("/api/appdetails", [](const httplib::Request& req, httplib::Response& res) {
        std::string appids = req.get_param_value("appids");
        ojson j = ojson::object();
        if (!appids.empty()) {
            int64_t steamAppId = 0;
            parseInt64(json(appids), steamAppId);
            ojson developers = ojson::array();
            developers.push_back("NEXON Games");
            ojson publishers = ojson::array();
            publishers.push_back("NEXON Games");
            ojson details = ojson::object();
            details["success"] = true;
            ojson data = ojson::object();
            data["type"] = "game";
            data["name"] = "Blue Archive";
            data["steam_appid"] = steamAppId;
            data["required_age"] = 0;
            data["is_free"] = true;
            data["developers"] = developers;
            data["publishers"] = publishers;
            ojson platforms = ojson::object();
            platforms["windows"] = true;
            platforms["mac"] = false;
            platforms["linux"] = false;
            data["platforms"] = platforms;
            ojson releaseDate = ojson::object();
            releaseDate["coming_soon"] = false;
            releaseDate["date"] = "6 Nov, 2024";
            data["release_date"] = releaseDate;
            details["data"] = data;
            j[appids] = details;
        }
        sendJson(res, j);
    });

    // toy SDK country probe.
    srv.Get("/toy/v2/country", [](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["IP"] = "127.0.0.1";
        j["CountryCode"] = "US";
        sendJson(res, j);
    });

    // toy push policy query.
    auto pushPolicy = [](const httplib::Request& req, httplib::Response& res) {
        auto svcId = req.get_param_value("svcID");
        if (!svcId.empty()) {
            ojson j = ojson::object();
            j["push"] = ojson::object();
            j["kind"] = ojson::object();
            j["svcID"] = svcId;
            j["npToken"] = req.get_param_value("npToken");
            sendJson(res, j);
            return;
        }
        res.status = 200;
        res.body = "";
    };
    srv.Get("/toy-push/live/sdk/push/policy", pushPolicy);
    srv.Post("/toy-push/live/sdk/push/policy", pushPolicy);

    // analytics / user-meta probes that only need a 200 or empty JSON.
    srv.Post("/stream-processor-proxy/ap-northeast-1/client.all.secure",
             [](const httplib::Request&, httplib::Response& res) {
                 res.status = 200;
                 res.body = "";
             });
    srv.Post("/sdk-api/user-meta/last-login", [](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        sendJson(res, j);
    });
}

} // namespace millennium
