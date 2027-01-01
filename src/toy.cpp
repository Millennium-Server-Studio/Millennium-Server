#include "toy.hpp"

#include <string>

#include <cpp-httplib/httplib.h>

#include "crypto.hpp"
#include "util.hpp"

namespace millennium {

namespace {

constexpr const char* kHtmlType = "text/html; charset=UTF-8";
constexpr const char* kJsonType = "application/json; charset=utf-8";

// The account GUID the toy SDK derives its NPSN AES key from. It is the value we
// hand back in signInWithTicket.result.guid, so the two must stay in lockstep.
// 对齐官方抓包：本机 Steam 账号的 npSN/guid = 20790000042575535。
constexpr int64_t kDefaultGuid = 20790000042575535LL;

std::string localBase(const Config& config) {
    return "http://" + config.host + ":" + std::to_string(config.port);
}

void sendJson(httplib::Response& res, const ojson& body, const std::string& type = kJsonType) {
    res.status = 200;
    res.set_content(body.dump(), type);
}

void sendBytes(httplib::Response& res, const Bytes& body, const std::string& type = kHtmlType) {
    res.status = 200;
    res.set_content(reinterpret_cast<const char*>(body.data()), body.size(), type);
}

Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// Encrypts a JSON body with the shared pre-gateway AES key when one is configured.
// Returns nullopt when no key is available, in which case callers fall back to
// plaintext so the endpoint still answers.
std::optional<Bytes> encryptShared(const Config& config, const std::string& plain) {
    if (config.toySharedAesKeyHex.empty()) return std::nullopt;
    auto key = hexDecode(config.toySharedAesKeyHex);
    if (!key || key->size() != 16) return std::nullopt;
    return aesEcbEncrypt(*key, toBytes(plain));
}

// Encrypts a JSON body with the NPSN key derived from the fixed account GUID.
Bytes encryptNpsn(const std::string& plain) {
    auto key = npsnAes128Key(kDefaultGuid);
    if (!key) return toBytes(plain);
    auto enc = aesEcbEncrypt(*key, toBytes(plain));
    return enc ? *enc : toBytes(plain);
}

ojson emptyArray() { return ojson::array(); }

ojson enterToyResult(const Config& config) {
    ojson service = ojson::object();
    service["title"] = "Blue Archive";
    service["buildVer"] = "2";
    service["policyApiVer"] = "2";
    service["termsApiVer"] = "2";
    service["useTPA"] = 0;
    service["useGbNpsn"] = 1;
    service["useGbKrpc"] = 1;
    service["useGbArena"] = 1;
    service["useGbJppc"] = 0;
    service["useGamania"] = 0;
    service["useToyBanDialog"] = 0;
    service["grbRating"] = "";
    service["networkCheckSampleRate"] = "3";
    service["nkMemberAccessCode"] = "0";
    service["useIdfaCollection"] = 0;
    service["useIdfaDialog"] = 0;
    service["useIdfaDialogNTest"] = 0;
    service["useNexonOTP"] = 0;
    service["useRegionLock"] = 0;
    service["usePcDirectRun"] = 0;
    service["useArenaCSByRegion"] = 0;
    service["usePlayNow"] = 0;
    ojson methinks = ojson::object();
    methinks["useAlwaysOnRecording"] = 0;
    methinks["useScreenshot"] = 0;
    methinks["useStreaming"] = 0;
    methinks["useSurvey"] = 0;
    service["methinksUsage"] = methinks;
    ojson livestream = ojson::object();
    livestream["useIM"] = 0;
    service["livestreamUsage"] = livestream;
    service["useExactAlarmActivation"] = 0;
    service["useCollectUserActivity"] = 0;
    ojson userActivityPush = ojson::object();
    userActivityPush["changePoints"] = emptyArray();
    userActivityPush["notificationType"] = "";
    service["userActivityDataPushNotification"] = userActivityPush;
    service["appAppAuthLoginIconUrl"] = "";
    service["useGuidCreationBlk"] = 0;
    service["guidCreationBlkWlCo"] = emptyArray();
    service["useArena2FA"] = 0;
    service["usePrimary"] = 1;
    service["loginUIType"] = "1";
    service["clientId"] = "MjcwOA";
    ojson memberships = ojson::array();
    for (int m : {101, 103, 110, 107, 9999}) memberships.push_back(m);
    service["useMemberships"] = memberships;
    ojson membershipsInfo = ojson::object();
    membershipsInfo["nexonNetSecretKey"] = "";
    membershipsInfo["nexonNetProductId"] = "";
    membershipsInfo["nexonNetRedirectUri"] = "";
    service["useMembershipsInfo"] = membershipsInfo;

    ojson result = ojson::object();
    result["gtable_url"] = localBase(config) + "/gid/2079.json";
    result["platform_sdk"] = "WINDOWS";
    result["service"] = service;
    result["endBanner"] = ojson::object();
    result["termsAgree"] = emptyArray();
    result["country"] = "US";
    ojson idfa = ojson::object();
    idfa["dialog"] = emptyArray();
    idfa["imgUrl"] = "";
    idfa["language"] = "";
    result["idfa"] = idfa;
    ojson useLocalPolicy = ojson::array();
    useLocalPolicy.push_back("0");
    useLocalPolicy.push_back("0");
    result["useLocalPolicy"] = useLocalPolicy;
    result["enableLogging"] = false;
    result["enablePlexLogging"] = false;
    result["enableForcePingLogging"] = false;
    result["userArenaRegion"] = 5;
    ojson offerwall = ojson::object();
    offerwall["id"] = 0;
    offerwall["title"] = "";
    result["offerwall"] = offerwall;
    result["useYoutubeRewardEvent"] = false;
    result["gpgCycle"] = 0;
    ojson eve = ojson::object();
    eve["domain"] = "https://eve.nexon.com";
    eve["gApi"] = "https://g-eve-apis.nexon.com";
    result["eve"] = eve;
    ojson insign = ojson::object();
    insign["useSimpleSignup"] = 0;
    insign["useKrpcSimpleSignup"] = 0;
    insign["useArenaSimpleSignup"] = 0;
    result["insign"] = insign;
    return result;
}

ojson signInResult() {
    ojson result = ojson::object();
    // 官方抓包：npSN 与 guid 一致，都是本机 Steam 账号的 Nexon Play ID。
    result["npSN"] = std::to_string(kDefaultGuid);
    result["guid"] = std::to_string(kDefaultGuid);
    result["umKey"] = "109:1120300221";
    result["npaCode"] = "0E032VW034F";
    result["npToken"] = "millennium-nptoken:" + randomGuid();
    result["sessionToken"] = "millennium-session:" + randomGuid();
    result["isNewUser"] = 0;
    result["loginResultType"] = 1;
    result["withdrawExpiresIn"] = 0;
    result["isSwap"] = false;
    result["termsAgree"] = emptyArray();
    result["terms"] = emptyArray();
    return result;
}

} // namespace

void registerToyRoutes(httplib::Server& srv, const Config& config) {
    auto prefix = [](httplib::Server& s, const char* suffix, const httplib::Server::Handler& h) {
        s.Post(std::string("/toy/sdk/") + suffix, h);
    };

    prefix(srv, "enterToy.nx", [&config](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["errorCode"] = 0;
        j["errorText"] = "Success";
        j["errorDetail"] = "";
        j["result"] = enterToyResult(config);
        sendJson(res, j, kHtmlType);
    });

    prefix(srv, "signInWithTicket.nx", [](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["errorCode"] = 0;
        j["errorDetail"] = "";
        j["errorText"] = "Success";
        j["result"] = signInResult();
        sendJson(res, j);
    });

    prefix(srv, "terms.nx", [](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["errorCode"] = 0;
        j["errorDetail"] = "";
        j["errorText"] = "Success";
        ojson result = ojson::object();
        result["terms"] = emptyArray();
        j["result"] = result;
        sendJson(res, j);
    });

    prefix(srv, "getCountry.nx", [&config](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["errorCode"] = -2;
        j["errorText"] = "Missing request parameters or incorrect format.";
        j["errorDetail"] = "";
        j["result"] = ojson::object();
        auto encrypted = encryptShared(config, j.dump());
        if (encrypted) {
            res.set_header("errorcode", "-2");
            res.set_header("access-control-allow-origin", "*");
            sendBytes(res, *encrypted);
            return;
        }
        res.set_header("errorcode", "-2");
        sendJson(res, j, kHtmlType);
    });

    prefix(srv, "getPromotion.nx", [&config](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["errorCode"] = 0;
        j["errorDetail"] = "";
        j["errorText"] = "Success";
        ojson result = ojson::object();
        result["bannerList"] = emptyArray();
        result["portraitBannerList"] = emptyArray();
        j["result"] = result;
        auto encrypted = encryptShared(config, j.dump());
        if (encrypted) {
            sendBytes(res, *encrypted);
            return;
        }
        sendJson(res, j, kHtmlType);
    });

    // NPSN-crypt Bolt family: getPolicyList / getUserInfo / getTermsList / logoutSVC.
    auto npsnFamily = [](const httplib::Request&, httplib::Response& res) {
        ojson j = ojson::object();
        j["errorCode"] = 0;
        j["errorText"] = "Success";
        j["errorDetail"] = "";
        ojson result = ojson::object();
        result["policyList"] = emptyArray();
        result["policy"] = emptyArray();
        result["terms"] = emptyArray();
        result["list"] = emptyArray();
        j["result"] = result;
        sendBytes(res, encryptNpsn(j.dump()));
    };
    prefix(srv, "getPolicyList.nx", npsnFamily);
    prefix(srv, "getUserInfo.nx", npsnFamily);
    prefix(srv, "getTermsList.nx", npsnFamily);
    prefix(srv, "logoutSVC.nx", npsnFamily);

    // gamescale 原生 SDK 被改写到 loopback 后，toy 调用直接 POST 裸 /toy（丢掉 /sdk/<action>.nx），
    // 动作靠请求体区分。官方抓包证实 {appId,mk,uuid} 这个 body 即 signInWithTicket.nx。
    auto toyBase = [&config](const httplib::Request& req, httplib::Response& res) {
        const std::string& b = req.body;
        std::cout << "[toy][base] bodyLen=" << req.body.size() << " body=" << b.substr(0, 400) << std::endl;
        bool isEnter = b.find("\"uuid\"") == std::string::npos &&
                       (b.find("enterToy") != std::string::npos);
        ojson j = ojson::object();
        j["errorCode"] = 0;
        j["errorText"] = "Success";
        j["errorDetail"] = "";
        if (isEnter) {
            j["result"] = enterToyResult(config);
            sendJson(res, j, kHtmlType);
            return;
        }
        // 默认按 signInWithTicket 处理（含 {appId,mk,uuid} 体）。
        ojson result = signInResult();
        j["result"] = result;
        res.set_header("errorcode", "0");
        res.set_header("access-control-allow-origin", "*");
        sendJson(res, j, kHtmlType);
    };
    srv.Post("/toy", toyBase);
    srv.Post("/toy/sdk", toyBase);
    srv.Get("/toy", toyBase);
}

} // namespace millennium
