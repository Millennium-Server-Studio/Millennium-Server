#include "handlers.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>

#include "gateway.hpp"

namespace millennium {

namespace {

struct SessionInfo {
    int64_t accountId = 0;
    std::string token;
};

struct Partial {
    ojson body = ojson::object();
    bool protocolAtEnd = false;
    bool ticks = true;
    bool includeStatic = false;
    bool hasExplicitSession = false;
    SessionInfo session;
    bool echoSession = false;
    int64_t extraNotification = 0;
};

std::string scalarToString(const json& v) {
    if (v.is_string()) return v.get<std::string>();
    if (v.is_boolean()) return v.get<bool>() ? "true" : "false";
    if (v.is_number_integer()) return std::to_string(v.get<int64_t>());
    if (v.is_number_unsigned()) return std::to_string(v.get<uint64_t>());
    if (v.is_number_float()) {
        double d = v.get<double>();
        char buf[64];
        if (d == static_cast<double>(static_cast<long long>(d))) {
            std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(d));
        } else {
            std::snprintf(buf, sizeof(buf), "%.17g", d);
        }
        return std::string(buf);
    }
    return "";
}

std::string jsonString(const json& j, const char* key) {
    if (!j.contains(key)) return "";
    return scalarToString(j[key]);
}

int64_t jsonInt(const json& j, const char* key, int64_t fallback = 0) {
    if (!j.contains(key)) return fallback;
    int64_t out = fallback;
    if (parseInt64(j[key], out)) return out;
    return fallback;
}

bool jsonBool(const json& j, const char* key, bool fallback = false) {
    if (!j.contains(key)) return fallback;
    const auto& v = j[key];
    if (v.is_boolean()) return v.get<bool>();
    if (v.is_number_integer()) return v.get<int64_t>() != 0;
    return fallback;
}

ojson toOrdered(const json& v) {
    try {
        return ojson::parse(v.dump());
    } catch (...) {
        return ojson::object();
    }
}

SessionInfo extractSession(const json& req) {
    SessionInfo s;
    if (req.contains("SessionKey") && req["SessionKey"].is_object()) {
        const auto& sk = req["SessionKey"];
        s.accountId = jsonInt(sk, "AccountServerId", 0);
        s.token = jsonString(sk, "MxToken");
    }
    return s;
}

bool requiresSession(int protocolId) {
    switch (protocolId) {
        case 1:     // System_Version
        case 1007:  // Account_PassCheck
        case 1009:  // Account_CheckYostar
        case 1014:  // Account_CheckNexon
        case 50000:
        case 50001:
        case 50002:
        case 50003:
            return false;
        default:
            return true;
    }
}

int64_t todayMidnight(int64_t nowUnix) {
    std::string d = formatDate(nowUnix);
    if (d.size() >= 10) return parseDateValue(d.substr(0, 10));
    return 0;
}

int localYear(int64_t unixSeconds) {
    std::time_t t = static_cast<std::time_t>(unixSeconds);
    std::tm tmv{};
#if defined(_WIN32)
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    return tmv.tm_year + 1900;
}

size_t utf8CharCount(const std::string& s) {
    size_t n = 0;
    for (unsigned char c : s) {
        if ((c & 0xC0) != 0x80) ++n;
    }
    return n;
}

ojson staticOpenConditionsJson() {
    ojson j = ojson::object();
    for (const auto& k : staticOpenConditionKeys()) j[k] = 0;
    return j;
}

ojson openConditionNumbersJson() {
    ojson arr = ojson::array();
    for (int v : staticOpenConditionValues()) arr.push_back(v);
    return arr;
}

std::string buildEncryptedUid(int64_t id) {
    Bytes h = sha256("millennium-uid:" + std::to_string(id));
    Bytes first(h.begin(), h.begin() + 16);
    std::string s = base32Encode(first);
    if (s.size() > 26) s.resize(26);
    return s;
}

std::string buildFriendCode(int64_t accountId) {
    Bytes h = sha256("millennium-friend:" + std::to_string(accountId));
    std::string code;
    code.reserve(8);
    for (int i = 0; i < 8; ++i) {
        code.push_back(static_cast<char>('A' + (h[static_cast<size_t>(i)] % 26)));
    }
    return code;
}

ojson arenaPlayerInfoJson(int64_t now) {
    ojson a = ojson::object();
    a["CurrentSeasonId"] = 1;
    a["PlayerGroupId"] = 1;
    a["CurrentRank"] = 1;
    a["TimeRewardLastUpdateTime"] = formatDate(now);
    a["BattleEnterActiveTime"] = formatDate(now);
    a["DailyRewardActiveTime"] = formatDate(now);
    return a;
}

} // namespace

Dispatcher::Dispatcher(Storage& storage, const Config& config, SessionCryptoService& crypto)
    : storage_(storage), config_(config), crypto_(crypto) {}

std::shared_ptr<std::timed_mutex> Dispatcher::accountMutex(int64_t accountId) {
    std::lock_guard<std::mutex> lock(poolMutex_);
    auto it = accountMutexes_.find(accountId);
    if (it == accountMutexes_.end()) {
        auto m = std::make_shared<std::timed_mutex>();
        accountMutexes_[accountId] = m;
        return m;
    }
    return it->second;
}

HandlerResult Dispatcher::handle(int protocolId, const json& request, bool glAlias) {
    int64_t now = unixNow();
    auto error = [](int code) {
        HandlerResult r;
        r.ok = false;
        r.errorCode = code;
        return r;
    };

    SessionInfo reqSession = extractSession(request);

    std::unique_lock<std::timed_mutex> accountLock;
    if (reqSession.accountId != 0) {
        auto mtx = accountMutex(reqSession.accountId);
        accountLock = std::unique_lock<std::timed_mutex>(*mtx, std::defer_lock);
        if (!accountLock.try_lock_for(std::chrono::seconds(20))) return error(kErrServerFailedToHandleRequest);
    }

    if (requiresSession(protocolId)) {
        if (reqSession.accountId == 0 || reqSession.token.empty()) return error(kErrInvalidSession);
        if (!storage_.authenticateSession(reqSession.accountId, reqSession.token, now)) return error(kErrInvalidSession);
    }

    int64_t accountId = reqSession.accountId;
    std::optional<AccountRow> accountOpt;
    if (accountId != 0) accountOpt = storage_.accountById(accountId);

    // Notification baseline: every in-session response except the four skip protocols.
    int64_t baseline = 0;
    if (accountId != 0 && protocolId != 3 && protocolId != 37000 && protocolId != 37001 && protocolId != 1005) {
        baseline = accountOpt ? accountOpt->forcedFlags : 0;
        if (storage_.countValidUnread(accountId, now, false) > 0) baseline |= kNoticeHasUnreadMail;
    }

    auto currencyDBFor = [&](int64_t level) -> ojson {
        CurrencyRow row = storage_.getCurrency(accountId, now);
        ensureCurrencyDefaults(row, now);
        return accountCurrencyDBJson(level, row, now);
    };

    auto mailParcelsToResult = [&]() -> ojson {
        return ojson::object();
    };
    (void)mailParcelsToResult;

    Partial p;

    if (protocolId == 1) { // System_Version
        p.body["CurrentVersion"] = config_.authCurrentVersion;
    } else if (protocolId == 2) { // Session_Info
        // empty
    } else if (protocolId == 3) { // NetworkTime_Sync
        p.body["ReceiveTick"] = unixToNetTicks(now);
        p.body["EchoSendTick"] = nowFtTicks();
    } else if (protocolId == 4) { // NetworkTime_SyncReply
        // empty
    } else if (protocolId == 1002 || protocolId == 1012) { // Account_Auth / Account_Auth2
        if (!accountOpt) return error(500);
        const AccountRow& acc = *accountOpt;
        p.body["CurrentVersion"] = config_.authCurrentVersion;
        p.body["TTSCdnUri"] = "https://ba.dn.nexoncdn.co.kr/tts/version2/";
        p.body["AccountDB"] = accountDBJson(acc);
        p.body["OptionDB"] = ojson::object();
        for (const char* k : {"AttendanceBookRewards", "AttendanceHistoryDBs", "RepurchasableMonthlyProductCountDBs",
                              "MonthlyProductParcel", "MonthlyProductMail", "BiweeklyProductParcel", "BiweeklyProductMail",
                              "WeeklyProductParcel", "WeeklyProductMail"}) {
            p.body[k] = ojson::array();
        }
        p.body["EncryptedUID"] = buildEncryptedUid(acc.publisherAccountId != 0 ? acc.publisherAccountId : acc.serverId);
        p.body["AccountRestrictionsDB"] = ojson::object();
        p.body["IssueAlertInfos"] = ojson::array();
        p.body["StreakRecordDBs"] = ojson::array();
        p.body["SeasonRecordDBs"] = ojson::array();
        p.body["AccountLimitedFlashSaleDBs"] = ojson::array();
        p.body["NewlyAddedShopCashIds"] = ojson::array();
        p.includeStatic = true;
        p.echoSession = true;
    } else if (protocolId == 1001) { // Account_Nickname
        if (!accountOpt) return error(500);
        std::string nickname = jsonString(request, "Nickname");
        if (trimCopy(nickname).empty()) return error(kErrAccountNicknameEmptyString);
        if (utf8CharCount(nickname) > 20) return error(kErrAccountNicknameWithInvalidLength);
        AccountRow acc = *accountOpt;
        acc.nickname = nickname;
        acc.callName = nickname;
        acc.callNameUpdateTime = todayMidnight(now);
        storage_.saveAccount(acc);
        p.body["AccountDB"] = accountDBJson(acc);
    } else if (protocolId == 1010) { // Account_CallName
        if (!accountOpt) return error(500);
        AccountRow acc = *accountOpt;
        auto applyOptional = [&](const char* key, std::optional<std::string>& target) {
            if (!request.contains(key)) return;
            const auto& v = request[key];
            if (v.is_null()) { target.reset(); return; }
            if (!v.is_string()) return;
            std::string val = v.get<std::string>();
            if (val.empty()) target.reset(); else target = val;
        };
        applyOptional("CallName", acc.callName);
        applyOptional("CallNameKatakana", acc.callNameKatakana);
        applyOptional("CallNameKorean", acc.callNameKorean);
        if (request.contains("CallName")) acc.callNameUpdateTime = todayMidnight(now);
        storage_.saveAccount(acc);
        p.body["AccountDB"] = accountDBJson(acc);
    } else if (protocolId == 1011) { // Account_BirthDay
        if (!accountOpt) return error(500);
        int64_t bd = request.contains("BirthDay") ? parseDateValue(request["BirthDay"], 0) : 0;
        if (bd < 0) bd = 0;
        AccountRow acc = *accountOpt;
        acc.birthDay = bd;
        storage_.saveAccount(acc);
        p.body["AccountDB"] = accountDBJson(acc);
    } else if (protocolId == 1003) { // Account_CurrencySync
        if (!accountOpt) return error(500);
        p.body["AccountCurrencyDB"] = currencyDBFor(accountOpt->level);
        p.body["ExpiredCurrency"] = ojson::object();
    } else if (protocolId == 1004) { // Account_SetRepresentCharacterAndComment
        if (!accountOpt) return error(500);
        AccountRow acc = *accountOpt;
        int64_t repId = jsonInt(request, "RepresentCharacterServerId", 0);
        if (repId != 0) acc.representCharacterServerId = repId;
        if (request.contains("Comment")) {
            const auto& c = request["Comment"];
            if (c.is_string()) acc.comment = c.get<std::string>();
            else if (c.is_null()) acc.comment.reset();
        }
        storage_.saveAccount(acc);
        p.body["AccountDB"] = accountDBJson(acc);
        if (repId != 0) {
            auto ch = storage_.findCharacterByServerId(accountId, repId);
            if (ch) p.body["RepresentCharacterDB"] = characterDBJson(*ch);
        }
    } else if (protocolId == 1005) { // Account_GetTutorial
        if (!accountOpt) return error(500);
        ojson ids = ojson::array();
        bool loaded = false;
        if (accountOpt->tutorialJson) {
            try {
                json v = json::parse(*accountOpt->tutorialJson);
                if (v.is_array()) {
                    for (const auto& e : v) {
                        if (e.is_number_integer()) ids.push_back(e.get<int64_t>());
                    }
                    loaded = true;
                }
            } catch (...) {
            }
        }
        if (!loaded) {
            for (int i = 1; i <= 27; ++i) ids.push_back(i);
        }
        p.body["TutorialIds"] = ids;
    } else if (protocolId == 1006) { // Account_SetTutorial
        if (!accountOpt) return error(500);
        ojson arr = ojson::array();
        if (request.contains("TutorialIds") && request["TutorialIds"].is_array()) {
            for (const auto& e : request["TutorialIds"]) {
                if (e.is_number_integer()) arr.push_back(e.get<int64_t>());
            }
        }
        AccountRow acc = *accountOpt;
        acc.tutorialJson = arr.dump();
        storage_.saveAccount(acc);
    } else if (protocolId == 1007) { // Account_PassCheck
        SessionCrypto sc;
        if (!crypto_.build(jsonString(request, "ClientGeneratedKey"), jsonString(request, "ClientGeneratedIV"), sc)) {
            return error(500);
        }
        p.body["EncryptedKey"] = sc.encryptedKey;
        p.body["SignedKey"] = sc.signedKey;
        p.body["EncryptedIV"] = sc.encryptedIv;
        p.body["SignedIV"] = sc.signedIv;
    } else if (protocolId == 1014 || protocolId == 1009) { // Account_CheckNexon / Account_CheckYostar
        bool yostar = (protocolId == 1009);
        int64_t publisherId = 0;
        std::string publisherToken;
        if (!yostar) {
            auto dec = base64Decode(jsonString(request, "EnterTicket"));
            if (!dec) return error(kErrEnterTicketInvalid);
            std::string text(dec->begin(), dec->end());
            auto slash = text.find('/');
            if (slash == std::string::npos) return error(kErrEnterTicketInvalid);
            if (!parseInt64(text.substr(0, slash), publisherId) || publisherId == 0) return error(kErrEnterTicketInvalid);
            publisherToken = text.substr(slash + 1);
        } else {
            publisherId = jsonInt(request, "UID", 0);
            auto dec = base64Decode(jsonString(request, "EnterTicket"));
            if (dec && !dec->empty()) {
                std::string text(dec->begin(), dec->end());
                auto slash = text.find('/');
                if (slash != std::string::npos) {
                    int64_t ticketId = 0;
                    if (publisherId == 0 && parseInt64(text.substr(0, slash), ticketId)) publisherId = ticketId;
                    publisherToken = text.substr(slash + 1);
                } else {
                    publisherToken = text;
                }
            }
            if (publisherToken.empty()) publisherToken = jsonString(request, "Cookie");
            if (publisherId == 0) return error(kErrEnterTicketInvalid);
        }

        auto existing = storage_.accountByPublisher(publisherId);
        int64_t accId = 0;
        if (existing) {
            accId = existing->serverId;
        } else {
            accId = storage_.createAccount(publisherId, now);
            if (accId == 0) return error(500);
        }
        storage_.setPublisherToken(publisherId, publisherToken);
        std::string mxToken = randomGuid();
        storage_.upsertSession(accId, mxToken, now);

        SessionCrypto sc;
        if (!crypto_.build(jsonString(request, "ClientGeneratedKey"), jsonString(request, "ClientGeneratedIV"), sc)) {
            return error(500);
        }
        p.body["ResultState"] = 1;
        p.body[yostar ? "ResultMessag" : "ResultMessage"] = "";
        p.body["Birth"] = "";
        p.body["EncryptedKey"] = sc.encryptedKey;
        p.body["SignedKey"] = sc.signedKey;
        p.body["EncryptedIV"] = sc.encryptedIv;
        p.body["SignedIV"] = sc.signedIv;
        p.hasExplicitSession = true;
        p.session = {accId, mxToken};
    } else if (protocolId == 1000) { // Account_Create
        if (!accountOpt) return error(500);
        AccountRow acc = *accountOpt;
        if (request.contains("PublisherAccountId")) {
            int64_t pub = jsonInt(request, "PublisherAccountId", acc.publisherAccountId);
            if (pub != 0) acc.publisherAccountId = pub;
        }
        storage_.saveAccount(acc);
        storage_.resetAccount(accountId, now);
        std::string mxToken = randomGuid();
        storage_.upsertSession(accountId, mxToken, now);
        p.hasExplicitSession = true;
        p.session = {accountId, mxToken};
    } else if (protocolId == 1013) { // Account_LinkReward
        // empty
    } else if (protocolId == 1015) { // Account_DetachNexon
        p.body["ResultState"] = 1;
    } else if (protocolId == 1016 || protocolId == 1017) { // ReportXignCodeCheater / DismissRepurchasablePopup
        // empty
    } else if (protocolId == 1018) { // Account_InvalidateToken
        storage_.deleteSession(accountId);
    } else if (protocolId == 1020) { // Account_VerifyCheckAdultAgree
        p.body["CheckAdultAgree"] = true;
    } else if (protocolId == 1021) { // Account_SetCheckAdultAgree
        // empty
    } else if (protocolId == 1022) { // Account_Reset
        storage_.resetAccount(accountId, now);
    } else if (protocolId == 1023) { // Account_RequestBirthdayMail
        if (!accountOpt) return error(500);
        AccountRow acc = *accountOpt;
        int year = localYear(now);
        if (acc.birthdayMailYear != year) {
            MailRow m;
            m.accountId = accountId;
            m.type = 25;
            m.uniqueId = -1;
            m.sender = "Arona";
            m.comment = "Happy Birthday!";
            m.sendDate = now;
            m.expireDate = now + 7 * 86400;
            std::vector<ParcelRequest> parcels = {{kParcelCurrency, kCurrencyGemPaid, 600}};
            m.parcelInfosJson = serializeParcelRequests(parcels);
            storage_.insertMail(m);
            acc.birthdayMailYear = year;
            acc.newMailPending = true;
            storage_.saveAccount(acc);
        }
    } else if (protocolId == 1024) { // Account_CheckAccountLevelReward
        if (!accountOpt) return error(500);
        ojson ids = ojson::array();
        if (accountOpt->levelRewardClaimedJson) {
            try {
                json v = json::parse(*accountOpt->levelRewardClaimedJson);
                if (v.is_array()) {
                    for (const auto& e : v) {
                        if (e.is_number_integer()) ids.push_back(e.get<int64_t>());
                    }
                }
            } catch (...) {
            }
        }
        p.body["AccountLevelRewardIds"] = ids;
    } else if (protocolId == 1025) { // Account_ReceiveAccountLevelReward
        if (!accountOpt) return error(500);
        p.body["ReceivedAccountLevelRewardIds"] = ojson::array();
        p.body["ParcelResultDB"] = settleParcels(storage_, accountId, {}, now);
    } else if (protocolId == 1019) { // Account_LoginSync
        if (!accountOpt) return error(500);
        AccountRow acc = *accountOpt;
        acc.lastConnectTime = now;
        storage_.saveAccount(acc);

        auto child = [](int proto) -> ojson {
            ojson c = ojson::object();
            c["Protocol"] = proto;
            return c;
        };

        {
            ojson c = child(20000);
            c["CafeDBs"] = ojson::array();
            c["FurnitureDBs"] = ojson::array();
            p.body["CafeGetInfoResponse"] = c;
        }
        {
            ojson c = child(1003);
            c["AccountCurrencyDB"] = currencyDBFor(acc.level);
            c["ExpiredCurrency"] = ojson::object();
            p.body["AccountCurrencySyncResponse"] = c;
        }
        {
            ojson c = child(2000);
            ojson arr = ojson::array();
            for (const auto& r : storage_.listCharacters(accountId)) arr.push_back(characterDBJson(r));
            c["CharacterDBs"] = arr;
            c["TSSCharacterDBs"] = ojson::array();
            c["WeaponDBs"] = ojson::array();
            c["CostumeDBs"] = ojson::array();
            p.body["CharacterListResponse"] = c;
        }
        {
            ojson c = child(3000);
            ojson arr = ojson::array();
            for (const auto& r : storage_.listEquipment(accountId)) arr.push_back(equipmentDBJson(r));
            c["EquipmentDBs"] = arr;
            p.body["EquipmentItemListResponse"] = c;
        }
        {
            ojson c = child(44000);
            c["GearDBs"] = ojson::array();
            p.body["CharacterGearListResponse"] = c;
        }
        {
            ojson c = child(5000);
            ojson arr = ojson::array();
            for (const auto& r : storage_.listEchelons(accountId)) {
                try { arr.push_back(ojson::parse(r.json)); } catch (...) {}
            }
            c["EchelonDBs"] = arr;
            p.body["EchelonListResponse"] = c;
        }
        {
            ojson c = child(12000);
            ojson dbs = ojson::array();
            ojson ids = ojson::array();
            for (int64_t id : storage_.listMemoryLobbies(accountId)) {
                dbs.push_back(memoryLobbyDBJson(id));
                ids.push_back(id);
            }
            c["MemoryLobbyDBs"] = dbs;
            c["MemoryLobbyIds"] = ids;
            p.body["MemoryLobbyListResponse"] = c;
        }
        {
            ojson c = child(6000);
            c["CampaignChapterClearRewardHistoryDBs"] = ojson::array();
            c["StageHistoryDBs"] = ojson::array();
            c["StrategyObjecthistoryDBs"] = ojson::array();
            p.body["CampaignListResponse"] = c;
        }
        {
            ojson c = child(22001);
            c["ArenaPlayerInfoDB"] = arenaPlayerInfoJson(now);
            p.body["ArenaLoginResponse"] = c;
        }
        {
            ojson c = child(17018);
            c["SeasonType"] = 1;
            p.body["RaidLoginResponse"] = c;
        }
        {
            ojson c = child(45000);
            c["SeasonType"] = 1;
            p.body["EliminateRaidLoginResponse"] = c;
        }
        p.body["CraftInfoListResponse"] = child(21000);
        {
            ojson c = child(28001);
            ojson member = ojson::object();
            member["AccountId"] = accountId;
            c["AccountClanMemberDB"] = member;
            p.body["ClanLoginResponse"] = c;
        }
        {
            ojson c = child(33000);
            c["MomoTalkOutLineDBs"] = ojson::array();
            c["FavorScheduleRecords"] = ojson::object();
            p.body["MomotalkOutlineResponse"] = c;
        }
        {
            ojson c = child(19000);
            c["ScenarioHistoryDBs"] = ojson::array();
            c["ScenarioHistoryIds"] = ojson::array();
            c["ScenarioGroupHistoryDBs"] = ojson::array();
            p.body["ScenarioListResponse"] = c;
        }
        {
            ojson c = child(10006);
            c["ShopFreeRecruitHistoryDBs"] = ojson::array();
            p.body["ShopGachaRecruitListResponse"] = c;
        }
        p.body["TimeAttackDungeonLoginResponse"] = child(39006);
        {
            ojson c = child(30041);
            c["PermanentDBs"] = ojson::array();
            p.body["EventContentPermanentListResponse"] = c;
        }
        {
            ojson c = child(46000);
            ojson a = ojson::object();
            a["AccountId"] = accountId;
            c["AccountAttachmentDB"] = a;
            p.body["AttachmentGetResponse"] = c;
        }
        {
            ojson c = child(29005);
            for (const char* k : {"CountList", "OrderList", "MonthlyProductList", "ProductMonthlyIdInMailList", "GachaTicketItemIdList",
                                  "BlockedProductDBs", "BattlePassProductList", "BattlePassIdInMailList", "DailyRecordIdInMailList"}) {
                c[k] = ojson::array();
            }
            p.body["BillingPurchaseListByNexonResponse"] = c;
        }
        {
            ojson c = child(46001);
            c["EmblemDBs"] = ojson::array();
            p.body["AttachmentEmblemListResponse"] = c;
        }
        {
            ojson c = child(46004);
            c["StudentFrameDBs"] = ojson::array();
            p.body["AttachmentStudentFrameListResponse"] = c;
        }
        {
            ojson c = child(27002);
            c["MultiSweepPresetDBs"] = ojson::array();
            p.body["ContentSweepMultiSweepPresetListResponse"] = c;
        }
        p.body["StickerListResponse"] = child(47000);
        {
            ojson c = child(49000);
            c["MultiFloorRaidDBs"] = ojson::array();
            int64_t t = unixToNetTicks(now);
            if (t != 0) c["ServerTimeTicks"] = t;
            p.body["MultiFloorRaidSyncResponse"] = c;
        }
        p.body["MultiFloorRaidLoginResponse"] = child(49004);
        p.body["FriendCode"] = buildFriendCode(accountId);
        p.body["PickupFirstGetHistoryDBs"] = ojson::array();
        {
            ojson ids = ojson::array();
            if (acc.levelRewardClaimedJson) {
                try {
                    json v = json::parse(*acc.levelRewardClaimedJson);
                    if (v.is_array()) {
                        for (const auto& e : v) {
                            if (e.is_number_integer()) ids.push_back(e.get<int64_t>());
                        }
                    }
                } catch (...) {
                }
            }
            p.body["AccountLevelRewardIds"] = ids;
        }
        p.body["SNSPostDBs"] = ojson::array();
        p.includeStatic = true;
    } else if (protocolId == 7001) { // Mail_Check
        int64_t common = storage_.countValidUnread(accountId, now, false);
        int64_t semi = storage_.countValidUnread(accountId, now, true);
        if (common != 0) p.body["CommonMailCount"] = common;
        if (semi != 0) p.body["SemiPermanentMailCount"] = semi;
        if (storage_.consumeNewMailPending(accountId)) p.extraNotification |= kNoticeNewMailArrived;
    } else if (protocolId == 7000) { // Mail_List
        bool isRead = jsonBool(request, "IsReadMail", false);
        int rule = static_cast<int>(jsonInt(request, "mailSortingRule", 0));
        bool desc = jsonBool(request, "IsDescending", false);
        int64_t pivotRaw = request.contains("PivotTime") ? parseDateValue(request["PivotTime"], 0) : 0;
        bool hasPivot = pivotRaw > 0 && pivotRaw < 253402300799LL;

        struct Entry {
            MailRow mail;
            int64_t sortDate = 0;
        };
        std::vector<Entry> entries;
        for (const auto& m : storage_.listMails(accountId, false)) {
            if (!isRead) {
                if (m.receiptDate != 0) continue;
                if (m.expireDate != 0 && m.expireDate <= now) continue;
                int64_t sd = (rule == 1) ? m.expireDate : m.sendDate;
                entries.push_back({m, sd});
            } else {
                if (m.receiptDate == 0) continue;
                entries.push_back({m, m.receiptDate});
            }
        }
        // Count is the whole selected mailbox, not the returned window.
        const int64_t totalCount = static_cast<int64_t>(entries.size());
        if (hasPivot) {
            entries.erase(std::remove_if(entries.begin(), entries.end(),
                                         [&](const Entry& e) { return desc ? (e.sortDate > pivotRaw) : (e.sortDate < pivotRaw); }),
                          entries.end());
        }
        std::sort(entries.begin(), entries.end(), [&](const Entry& a, const Entry& b) {
            if (a.sortDate != b.sortDate) return desc ? a.sortDate > b.sortDate : a.sortDate < b.sortDate;
            return desc ? a.mail.serverId > b.mail.serverId : a.mail.serverId < b.mail.serverId;
        });
        if (!entries.empty()) {
            ojson arr = ojson::array();
            for (const auto& e : entries) arr.push_back(mailDBJson(e.mail));
            p.body["MailDBs"] = arr;
        }
        if (totalCount != 0) p.body["Count"] = totalCount;
    } else if (protocolId == 7002) { // Mail_Receive
        ojson echoed = ojson::array();
        bool echoPresent = false;
        std::vector<ParcelRequest> allParcels;
        std::vector<std::pair<int64_t, MailRow>> toMark;
        if (request.contains("MailServerIds") && request["MailServerIds"].is_array()) {
            echoPresent = true;
            std::vector<int64_t> seen;
            for (const auto& v : request["MailServerIds"]) {
                int64_t id = 0;
                if (!parseInt64(v, id)) continue;
                echoed.push_back(id);
                if (std::find(seen.begin(), seen.end(), id) != seen.end()) continue;
                seen.push_back(id);
                auto mail = storage_.getMail(accountId, id);
                if (!mail || mail->isSemi) continue;
                if (mail->receiptDate != 0) continue;
                if (mail->expireDate != 0 && mail->expireDate <= now) continue;
                auto parcels = parseParcelRequests(mail->parcelInfosJson);
                allParcels.insert(allParcels.end(), parcels.begin(), parcels.end());
                toMark.push_back({id, *mail});
            }
        }
        for (auto& kv : toMark) {
            kv.second.receiptDate = now;
            storage_.updateMail(kv.second);
        }
        if (echoPresent) p.body["MailServerIds"] = echoed;
        p.body["ParcelResultDB"] = settleParcels(storage_, accountId, allParcels, now);
        p.body["BattlePassInfoDBs"] = ojson::array();
    } else if (protocolId == 7003) { // Mail_ListSemiPermanent
        ojson arr = ojson::array();
        for (const auto& m : storage_.listMails(accountId, true)) {
            if (!m.isSemi) continue;
            if (m.receiptDate != 0) continue;
            if (m.expireDate != 0 && m.expireDate <= now) continue;
            arr.push_back(mailDBJson(m));
        }
        p.body["MailDBs"] = arr;
        if (!arr.empty()) p.body["Count"] = static_cast<int64_t>(arr.size());
    } else if (protocolId == 7004) { // Mail_ReceiveSemiPermanent
        int64_t mailId = jsonInt(request, "MailDBId", 0);
        auto mail = storage_.getMail(accountId, mailId);
        if (!mail) return error(kErrMailReceiveRequestInvalid);
        auto parcels = parseParcelRequests(mail->parcelInfosJson);
        ojson result = settleParcels(storage_, accountId, parcels, now);
        storage_.deleteMail(accountId, mailId);
        p.body["MailDBId"] = mailId;
        p.body["ParcelResultDB"] = result;
    } else if (protocolId == 36000) { // Notification_LobbyCheck
        int64_t common = storage_.countValidUnread(accountId, now, false);
        int64_t semi = storage_.countValidUnread(accountId, now, true);
        if (common != 0) {
            p.body["UnreadMailCount"] = common;
            p.body["UnreadCommonMailCount"] = common;
        }
        if (semi != 0) p.body["UnreadSemiPermanentMailCount"] = semi;
        p.body["EventRewardIncreaseDBs"] = ojson::array();
    } else if (protocolId == 36001) { // Notification_EventContentReddotCheck
        p.body["Reddots"] = ojson::object();
    } else if (protocolId == 37000) { // ProofToken_RequestQuestion
        Bytes rnd = randomBytes(8);
        uint64_t raw = 0;
        for (int i = 0; i < 8; ++i) raw |= (static_cast<uint64_t>(rnd[static_cast<size_t>(i)]) << (8 * i));
        int64_t answer = static_cast<int64_t>((raw & ((1ULL << 32) - 1ULL)) | (1ULL << 16));
        {
            std::lock_guard<std::mutex> lock(pendingMutex_);
            pendingAnswers_[accountId] = answer;
        }
        int64_t hint = answer & ~((1LL << 16) - 1LL);
        std::string decimal = std::to_string(answer);
        std::string wide = utf16le(decimal);
        Bytes wideBytes(wide.begin(), wide.end());
        std::string question = base32Encode(md5(wideBytes));
        p.body["Hint"] = hint;
        p.body["Question"] = question;
        p.protocolAtEnd = true;
        p.echoSession = true;
    } else if (protocolId == 37001) { // ProofToken_Submit
        int64_t answer = jsonInt(request, "Answer", 0);
        {
            std::lock_guard<std::mutex> lock(pendingMutex_);
            pendingAnswers_.erase(accountId);
        }
        (void)answer;
        p.echoSession = true;
    } else if (protocolId == 53000) { // Option_Save
        if (!accountOpt) return error(500);
        if (request.contains("OptionDB") && !request["OptionDB"].is_null()) {
            AccountRow acc = *accountOpt;
            acc.optionJson = request["OptionDB"].dump();
            storage_.saveAccount(acc);
        }
    } else if (protocolId == 16000) { // Toast_List
        p.body["ToastDBs"] = ojson::array();
    } else if (protocolId == 15000) { // OpenCondition_List
        p.body["ConditionContents"] = openConditionNumbersJson();
    } else if (protocolId == 15001) { // OpenCondition_Set
        ojson arr = ojson::array();
        if (request.contains("ConditionDB") && !request["ConditionDB"].is_null()) {
            arr.push_back(toOrdered(request["ConditionDB"]));
        }
        p.body["ConditionDBs"] = arr;
    } else if (protocolId == 15002) { // OpenCondition_EventList
        p.body["ConquestTiles"] = ojson::object();
        p.body["WorldRaidLocalBossDBs"] = ojson::object();
    } else if (protocolId == 2000) { // Character_List
        ojson arr = ojson::array();
        for (const auto& r : storage_.listCharacters(accountId)) arr.push_back(characterDBJson(r));
        p.body["CharacterDBs"] = arr;
        p.body["TSSCharacterDBs"] = ojson::array();
        p.body["WeaponDBs"] = ojson::array();
        p.body["CostumeDBs"] = ojson::array();
    } else if (protocolId == 2008) { // Character_SetFavorites
        if (!accountOpt) return error(500);
        auto isFavorite = [&](int64_t serverId) -> bool {
            if (!request.contains("ActivateByServerIds") || !request["ActivateByServerIds"].is_object()) return false;
            const auto& m = request["ActivateByServerIds"];
            auto it = m.find(std::to_string(serverId));
            if (it != m.end() && it->is_boolean()) return it->get<bool>();
            return false;
        };
        ojson favs = ojson::array();
        for (auto r : storage_.listCharacters(accountId)) {
            r.isFavorite = isFavorite(r.serverId);
            storage_.updateCharacter(r);
            if (r.isFavorite) favs.push_back(characterDBJson(r));
        }
        p.body["CharacterDBs"] = favs;
    } else if (protocolId == 4000) { // Item_List
        ojson arr = ojson::array();
        for (const auto& r : storage_.listItems(accountId)) arr.push_back(itemDBJson(r));
        p.body["ItemDBs"] = arr;
        p.body["ExpiryItemDBs"] = ojson::array();
    } else if (protocolId == 4001) { // Item_Sell
        if (!accountOpt) return error(500);
        if (request.contains("TargetServerIds") && request["TargetServerIds"].is_array()) {
            for (const auto& v : request["TargetServerIds"]) {
                int64_t id = 0;
                if (parseInt64(v, id)) storage_.deleteItem(accountId, id);
            }
        }
        CurrencyRow row = storage_.getCurrency(accountId, now);
        ensureCurrencyDefaults(row, now);
        p.body["AccountCurrencyDB"] = accountCurrencyDBJson(accountOpt->level, row, now);
    } else if (protocolId == 4003) { // Item_Lock
        int64_t target = jsonInt(request, "TargetServerId", 0);
        for (const auto& r : storage_.listItems(accountId)) {
            if (r.serverId == target) {
                p.body["ItemDB"] = itemDBJson(r);
                break;
            }
        }
    } else if (protocolId == 3000) { // Equipment_List
        ojson arr = ojson::array();
        for (const auto& r : storage_.listEquipment(accountId)) arr.push_back(equipmentDBJson(r));
        p.body["EquipmentDBs"] = arr;
    } else if (protocolId == 5000) { // Echelon_List
        ojson arr = ojson::array();
        for (const auto& r : storage_.listEchelons(accountId)) {
            try { arr.push_back(ojson::parse(r.json)); } catch (...) {}
        }
        p.body["EchelonDBs"] = arr;
        p.body["ArenaEchelonDB"] = ojson::object();
    } else if (protocolId == 5001) { // Echelon_Save
        if (!request.contains("EchelonDB") || !request["EchelonDB"].is_object()) return error(500);
        ojson db = toOrdered(request["EchelonDB"]);
        EchelonRecord rec;
        rec.echelonType = jsonInt(request["EchelonDB"], "EchelonType", 0);
        rec.echelonNumber = jsonInt(request["EchelonDB"], "EchelonNumber", 0);
        rec.extensionType = jsonInt(request["EchelonDB"], "ExtensionType", 0);
        rec.json = db.dump();
        storage_.saveEchelon(accountId, rec);
        p.body["EchelonDB"] = db;
    } else if (protocolId == 6000) { // Campaign_List
        p.body["CampaignChapterClearRewardHistoryDBs"] = ojson::array();
        p.body["StageHistoryDBs"] = ojson::array();
        p.body["StrategyObjecthistoryDBs"] = ojson::array();
    } else if (protocolId == 12000) { // MemoryLobby_List
        ojson dbs = ojson::array();
        ojson ids = ojson::array();
        for (int64_t id : storage_.listMemoryLobbies(accountId)) {
            dbs.push_back(memoryLobbyDBJson(id));
            ids.push_back(id);
        }
        p.body["MemoryLobbyDBs"] = dbs;
        p.body["MemoryLobbyIds"] = ids;
    } else if (protocolId == 12001) { // MemoryLobby_SetMain
        if (!accountOpt) return error(500);
        AccountRow acc = *accountOpt;
        acc.memoryLobbyUniqueId = jsonInt(request, "MemoryLobbyId", 0);
        storage_.saveAccount(acc);
        p.body["AccountDB"] = accountDBJson(acc);
    } else if (protocolId == 12002) { // MemoryLobby_UpdateLobbyMode
        if (!accountOpt) return error(500);
        AccountRow acc = *accountOpt;
        acc.lobbyMode = jsonBool(request, "IsMemoryLobbyMode", false) ? 1 : 0;
        storage_.saveAccount(acc);
    } else if (protocolId == 12003) { // MemoryLobby_Interact
        // The tap counter lives client-side; nothing to persist server-side.
    } else if (protocolId == 20000) { // Cafe_Get
        p.body["CafeDBs"] = ojson::array();
        p.body["FurnitureDBs"] = ojson::array();
    } else if (protocolId == 21000) { // Craft_List
        // empty
    } else if (protocolId == 22001) { // Arena_Login
        p.body["ArenaPlayerInfoDB"] = arenaPlayerInfoJson(now);
    } else if (protocolId == 17018) { // Raid_Login
        p.body["SeasonType"] = 1;
    } else if (protocolId == 45000) { // EliminateRaid_Login
        p.body["SeasonType"] = 1;
    } else if (protocolId == 28001) { // Clan_Login
        ojson member = ojson::object();
        member["AccountId"] = accountId;
        p.body["AccountClanMemberDB"] = member;
    } else if (protocolId == 29005) { // Billing_PurchaseListByNexon
        for (const char* k : {"CountList", "OrderList", "MonthlyProductList", "ProductMonthlyIdInMailList", "GachaTicketItemIdList",
                              "BlockedProductDBs", "BattlePassProductList", "BattlePassIdInMailList", "DailyRecordIdInMailList"}) {
            p.body[k] = ojson::array();
        }
    } else if (protocolId == 10006) { // Shop_GachaRecruitList
        p.body["ShopFreeRecruitHistoryDBs"] = ojson::array();
    } else if (protocolId == 33000) { // MomoTalk_OutLine
        p.body["MomoTalkOutLineDBs"] = ojson::array();
        p.body["FavorScheduleRecords"] = ojson::object();
    } else if (protocolId == 19000) { // Scenario_List
        p.body["ScenarioHistoryDBs"] = ojson::array();
        p.body["ScenarioHistoryIds"] = ojson::array();
        p.body["ScenarioGroupHistoryDBs"] = ojson::array();
    } else if (protocolId == 39006) { // TimeAttackDungeon_Login
        // empty
    } else if (protocolId == 30041) { // EventContent_PermanentList
        p.body["PermanentDBs"] = ojson::array();
    } else if (protocolId == 44000) { // CharacterGear_List
        p.body["GearDBs"] = ojson::array();
    } else if (protocolId == 46000) { // Attachment_Get
        ojson a = ojson::object();
        a["AccountId"] = accountId;
        p.body["AccountAttachmentDB"] = a;
    } else if (protocolId == 46001) { // Attachment_EmblemList
        p.body["EmblemDBs"] = ojson::array();
    } else if (protocolId == 46004) { // Attachment_StudentFrameList
        p.body["StudentFrameDBs"] = ojson::array();
    } else if (protocolId == 47000) { // Sticker_Login
        // empty
    } else if (protocolId == 27002) { // ContentSweep_MultiSweepPresetList
        p.body["MultiSweepPresetDBs"] = ojson::array();
    } else if (protocolId == 49000) { // MultiFloorRaid_Sync
        p.body["MultiFloorRaidDBs"] = ojson::array();
    } else if (protocolId == 49004) { // MultiFloorRaid_Login
        // empty
    } else if (protocolId == 50001 && !glAlias) { // Queuing_GetCryptoKeys
        SessionCrypto sc;
        if (!crypto_.build(jsonString(request, "ClientGeneratedKey"), jsonString(request, "ClientGeneratedIV"), sc)) {
            return error(500);
        }
        p.body["EncryptedKey"] = sc.encryptedKey;
        p.body["SignedKey"] = sc.signedKey;
        p.body["EncryptedIV"] = sc.encryptedIv;
        p.body["SignedIV"] = sc.signedIv;
        p.body["EncryptedSqlCipherKey"] = sc.encryptedSqlCipherKey;
        p.body["EncryptedSqlCipherLicense"] = sc.encryptedSqlCipherLicense;
        p.ticks = false;
    } else if (protocolId == 50002) { // Queuing_GetAuthTicket
        SessionCrypto sc;
        if (!crypto_.build(jsonString(request, "ClientGeneratedKey"), jsonString(request, "ClientGeneratedIV"), sc)) {
            return error(500);
        }
        std::string uid = scalarToString(request.contains("YostarUID") ? request["YostarUID"] : json());
        std::string yostarToken = jsonString(request, "YostarToken");
        std::string ticket = uid + "/" + yostarToken;
        p.body["EncryptedKey"] = sc.encryptedKey;
        p.body["SignedKey"] = sc.signedKey;
        p.body["EncryptedIV"] = sc.encryptedIv;
        p.body["SignedIV"] = sc.signedIv;
        p.body["EncryptedSqlCipherKey"] = sc.encryptedSqlCipherKey;
        p.body["EncryptedSqlCipherLicense"] = sc.encryptedSqlCipherLicense;
        p.body["Birth"] = "";
        p.body["AuthTicket"] = base64Encode(ticket);
        p.ticks = false;
    } else if (protocolId == 50000) { // Queuing_GetTicket (also GL alias target)
        std::string waiting = jsonString(request, "WaitingTicket");
        std::string npSn = request.contains("NpSN") ? scalarToString(request["NpSN"]) : "";
        std::string npToken = jsonString(request, "NpToken");
        int64_t seq = 130000000LL + (unixNow() % 10000000LL);
        if (!waiting.empty()) p.body["WaitingTicket"] = waiting;
        p.body["EnterTicket"] = base64Encode(npSn + "/" + npToken);
        p.body["TicketSequence"] = seq;
        p.body["AllowedSequence"] = seq + 1722;
        p.body["RequiredSecondsPerUser"] = 0.0058;
        p.body["Birth"] = "";
        p.body["ServerSeed"] = "";
        p.ticks = false;
    } else if (protocolId == 50003) { // Queuing_ProcessWaitingQueue
        std::string waiting = jsonString(request, "WaitingTicket");
        std::string authTicket = jsonString(request, "AuthTicket");
        std::string npSn = request.contains("NpSN") ? scalarToString(request["NpSN"]) : "";
        std::string npToken = jsonString(request, "NpToken");
        int64_t npSnNum = jsonInt(request, "NpSN", 0);
        if (!waiting.empty()) p.body["WaitingTicket"] = waiting;
        std::string enter;
        if (npSnNum != 0) {
            enter = base64Encode(npSn + "/" + npToken);
        } else if (!authTicket.empty()) {
            enter = authTicket;
        } else {
            enter = waiting;
        }
        p.body["EnterTicket"] = enter;
        p.body["ServerSeed"] = "";
        p.ticks = false;
    } else {
        return error(kErrServerFailedToHandleRequest);
    }

    int responseProtocol = glAlias ? 50001 : protocolId;
    ojson inner = ojson::object();
    if (!p.protocolAtEnd) inner["Protocol"] = responseProtocol;
    for (auto it = p.body.begin(); it != p.body.end(); ++it) {
        inner[it.key()] = it.value();
    }
    if (p.protocolAtEnd) inner["Protocol"] = responseProtocol;
    if (p.ticks) {
        int64_t ticks = unixToNetTicks(now);
        if (ticks != 0) inner["ServerTimeTicks"] = ticks;
    }
    int64_t notification = baseline | p.extraNotification;
    if (notification != 0) inner["ServerNotification"] = notification;
    if (p.includeStatic) inner["StaticOpenConditions"] = staticOpenConditionsJson();

    SessionInfo sess;
    bool hasSess = false;
    if (p.hasExplicitSession) {
        sess = p.session;
        hasSess = true;
    } else if (p.echoSession && reqSession.accountId != 0 && !reqSession.token.empty()) {
        sess = reqSession;
        hasSess = true;
    }
    if (hasSess) {
        inner["SessionKey"] = sessionKeyJson(sess.accountId, sess.token);
        if (sess.accountId != 0) inner["AccountId"] = sess.accountId;
    }

    HandlerResult result;
    result.ok = true;
    result.response = std::move(inner);
    return result;
}

} // namespace millennium
