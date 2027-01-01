#include "protocol.hpp"

#include <utility>

namespace millennium {

namespace {

struct ProtocolEntry {
    int id;
    const char* name;
};

const std::vector<ProtocolEntry>& protocolTable() {
    static const std::vector<ProtocolEntry> table = {
        {-1, "Error"},
        {0, "None"},
        {1, "System_Version"},
        {2, "Session_Info"},
        {3, "NetworkTime_Sync"},
        {4, "NetworkTime_SyncReply"},
        {1000, "Account_Create"},
        {1001, "Account_Nickname"},
        {1002, "Account_Auth"},
        {1003, "Account_CurrencySync"},
        {1004, "Account_SetRepresentCharacterAndComment"},
        {1005, "Account_GetTutorial"},
        {1006, "Account_SetTutorial"},
        {1007, "Account_PassCheck"},
        {1008, "Account_VerifyForYostar"},
        {1009, "Account_CheckYostar"},
        {1010, "Account_CallName"},
        {1011, "Account_BirthDay"},
        {1012, "Account_Auth2"},
        {1013, "Account_LinkReward"},
        {1014, "Account_CheckNexon"},
        {1015, "Account_DetachNexon"},
        {1016, "Account_ReportXignCodeCheater"},
        {1017, "Account_DismissRepurchasablePopup"},
        {1018, "Account_InvalidateToken"},
        {1019, "Account_LoginSync"},
        {1020, "Account_VerifyCheckAdultAgree"},
        {1021, "Account_SetCheckAdultAgree"},
        {1022, "Account_Reset"},
        {1023, "Account_RequestBirthdayMail"},
        {1024, "Account_CheckAccountLevelReward"},
        {1025, "Account_ReceiveAccountLevelReward"},
        {2000, "Character_List"},
        {2008, "Character_SetFavorites"},
        {3000, "Equipment_List"},
        {4000, "Item_List"},
        {4001, "Item_Sell"},
        {4003, "Item_Lock"},
        {5000, "Echelon_List"},
        {5001, "Echelon_Save"},
        {6000, "Campaign_List"},
        {7000, "Mail_List"},
        {7001, "Mail_Check"},
        {7002, "Mail_Receive"},
        {7003, "Mail_ListSemiPermanent"},
        {7004, "Mail_ReceiveSemiPermanent"},
        {10006, "Shop_GachaRecruitList"},
        {12000, "MemoryLobby_List"},
        {12001, "MemoryLobby_SetMain"},
        {12002, "MemoryLobby_UpdateLobbyMode"},
        {12003, "MemoryLobby_Interact"},
        {15000, "OpenCondition_List"},
        {15001, "OpenCondition_Set"},
        {15002, "OpenCondition_EventList"},
        {16000, "Toast_List"},
        {17018, "Raid_Login"},
        {19000, "Scenario_List"},
        {20000, "Cafe_Get"},
        {21000, "Craft_List"},
        {22001, "Arena_Login"},
        {27002, "ContentSweep_MultiSweepPresetList"},
        {28001, "Clan_Login"},
        {29005, "Billing_PurchaseListByNexon"},
        {30041, "EventContent_PermanentList"},
        {33000, "MomoTalk_OutLine"},
        {36000, "Notification_LobbyCheck"},
        {36001, "Notification_EventContentReddotCheck"},
        {37000, "ProofToken_RequestQuestion"},
        {37001, "ProofToken_Submit"},
        {39006, "TimeAttackDungeon_Login"},
        {44000, "CharacterGear_List"},
        {45000, "EliminateRaid_Login"},
        {46000, "Attachment_Get"},
        {46001, "Attachment_EmblemList"},
        {46004, "Attachment_StudentFrameList"},
        {47000, "Sticker_Login"},
        {49000, "MultiFloorRaid_Sync"},
        {49004, "MultiFloorRaid_Login"},
        {50000, "Queuing_GetTicket"},
        {50001, "Queuing_GetCryptoKeys"},
        {50002, "Queuing_GetAuthTicket"},
        {50003, "Queuing_ProcessWaitingQueue"},
        {53000, "Option_Save"},
    };
    return table;
}

} // namespace

std::optional<int> parseProtocolId(const json& value) {
    if (value.is_number_integer()) return static_cast<int>(value.get<int64_t>());
    if (value.is_number_unsigned()) return static_cast<int>(value.get<uint64_t>());
    if (value.is_number_float()) return static_cast<int>(value.get<double>());
    if (!value.is_string()) return std::nullopt;
    std::string s = trimCopy(value.get<std::string>());
    if (s.empty()) return std::nullopt;
    if (s[0] == '-' || std::isdigit(static_cast<unsigned char>(s[0]))) {
        try {
            size_t pos = 0;
            long long v = std::stoll(s, &pos);
            if (pos == s.size()) return static_cast<int>(v);
        } catch (...) {
        }
        return std::nullopt;
    }
    for (const auto& e : protocolTable()) {
        if (iequals(e.name, s)) return e.id;
    }
    return std::nullopt;
}

std::string protocolName(int id) {
    for (const auto& e : protocolTable()) {
        if (e.id == id) return e.name;
    }
    return "";
}

const std::vector<NamedParcelType>& parcelTypeNames() {
    static const std::vector<NamedParcelType> table = {
        {"None", 0},           {"Character", 1},      {"Currency", 2},       {"Equipment", 3},
        {"Item", 4},           {"GachaGroup", 5},     {"Product", 6},        {"Shop", 7},
        {"MemoryLobby", 8},    {"AccountExp", 9},     {"CharacterExp", 10},  {"FavorExp", 11},
        {"TSS", 12},           {"Furniture", 13},     {"ShopRefresh", 14},   {"LocationExp", 15},
        {"Recipe", 16},        {"CharacterWeapon", 17}, {"ProductMonthly", 18}, {"CharacterGear", 19},
        {"IdCardBackground", 20}, {"Emblem", 21},     {"Sticker", 22},       {"Costume", 23},
        {"PossessionCheck", 24}, {"BattlePassExp", 25}, {"SelectedCharacter", 26}, {"UnSelectedCharacter", 27},
        {"ProductBattlePass", 28}, {"ProductSelect", 29}, {"SNSPost", 30},   {"ProductDailyRecord", 31},
        {"StudentFrame", 32},  {"ProductStreakRecord", 33},
    };
    return table;
}

std::optional<int> parseParcelType(const json& value) {
    if (value.is_number_integer()) {
        int64_t v = value.get<int64_t>();
        if (v >= 0 && v <= 33) return static_cast<int>(v);
        return std::nullopt;
    }
    if (value.is_number_unsigned()) {
        uint64_t v = value.get<uint64_t>();
        if (v <= 33) return static_cast<int>(v);
        return std::nullopt;
    }
    if (!value.is_string()) return std::nullopt;
    std::string s = trimCopy(value.get<std::string>());
    if (s.empty()) return std::nullopt;
    if (std::isdigit(static_cast<unsigned char>(s[0]))) {
        int64_t v = 0;
        if (parseInt64(s, v) && v >= 0 && v <= 33) return static_cast<int>(v);
        return std::nullopt;
    }
    for (const auto& e : parcelTypeNames()) {
        if (iequals(e.name, s)) return e.id;
    }
    return std::nullopt;
}

const std::vector<NamedCurrency>& officialCurrencies() {
    static const std::vector<NamedCurrency> table = {
        {"Gem", 4},
        {"GemPaid", 2},
        {"GemBonus", 3},
        {"Gold", 1},
        {"ActionPoint", 5},
        {"AcademyTicket", 6},
        {"ArenaTicket", 7},
        {"RaidTicket", 8},
        {"WeekDungeonChaserATicket", 9},
        {"WeekDungeonChaserBTicket", 12},
        {"WeekDungeonChaserCTicket", 13},
        {"SchoolDungeonATicket", 14},
        {"SchoolDungeonBTicket", 15},
        {"SchoolDungeonCTicket", 16},
        {"TimeAttackDungeonTicket", 17},
        {"MasterCoin", 18},
        {"WorldRaidTicketA", 19},
        {"WorldRaidTicketB", 20},
        {"WorldRaidTicketC", 21},
        {"ChaserTotalTicket", 22},
        {"SchoolDungeonTotalTicket", 23},
        {"EliminateTicketA", 24},
        {"EliminateTicketB", 25},
        {"EliminateTicketC", 26},
        {"EliminateTicketD", 27},
        {"CafeSummonTicket1", 28},
        {"CafeSummonTicket2", 29},
    };
    return table;
}

std::string currencyTypeName(int id) {
    for (const auto& c : officialCurrencies()) {
        if (c.id == id) return c.name;
    }
    return "";
}

std::optional<int> parseCurrencyType(const json& value) {
    if (value.is_number_integer()) {
        int64_t v = value.get<int64_t>();
        if (v >= 0 && v <= 30) return static_cast<int>(v);
        return std::nullopt;
    }
    if (value.is_number_unsigned()) {
        uint64_t v = value.get<uint64_t>();
        if (v <= 30) return static_cast<int>(v);
        return std::nullopt;
    }
    if (!value.is_string()) return std::nullopt;
    std::string s = trimCopy(value.get<std::string>());
    if (s.empty()) return std::nullopt;
    if (std::isdigit(static_cast<unsigned char>(s[0]))) {
        int64_t v = 0;
        if (parseInt64(s, v) && v >= 0 && v <= 30) return static_cast<int>(v);
        return std::nullopt;
    }
    for (const auto& c : officialCurrencies()) {
        if (iequals(c.name, s)) return c.id;
    }
    return std::nullopt;
}

const std::vector<std::string>& staticOpenConditionKeys() {
    static const std::vector<std::string> keys = {
        "Shop", "Gacha", "LobbyIllust", "Raid", "Cafe", "Unit_Growth_Skill",
        "Unit_Growth_LevelUp", "Unit_Growth_Transcendence", "WeekDungeon", "Arena", "Academy", "Equip",
        "Item", "Mission", "WeekDungeon_Chase", "__Deprecated_WeekDungeon_FindGift",
        "__Deprecated_WeekDungeon_Blood", "Story_Sub", "Story_Replay", "None", "Shop_Gem", "Craft",
        "Student", "GuideMission", "Clan", "Echelon", "Campaign", "EventContent", "EventStage_1",
        "EventStage_2", "Talk", "Billing", "Schedule", "Story", "Tactic_Speed", "Cafe_Invite",
        "Cafe_Invite_2", "EventMiniGame_1", "SchoolDungeon", "TimeAttackDungeon", "ShiftingCraft",
        "Tactic_Skip", "Mulligan", "EventPermanent", "Main_L_1_2", "Main_L_1_3", "Main_L_1_4",
        "EliminateRaid", "Cafe_2", "MultiFloorRaid", "StrategySkip", "MinigameDreamMaker",
        "MiniGameDefense", "MiniGameCCG", "Main_L_1_5",
    };
    return keys;
}

const std::vector<int>& staticOpenConditionValues() {
    static const std::vector<int> values = {
        0, 1, 2, 3, 4, 5, 6, 7, 20, 8, 9, 10, 11, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        31, 32, 33, 34, 35, 36, 37, 38, 52, 39, 40, 41, 42, 44, 45, 46, 47, 48, 49, 50, 51, 53, 54, 55, 56, 57, 58,
    };
    return values;
}

const std::vector<std::string>& currencyKeys() {
    static const std::vector<std::string> keys = [] {
        std::vector<std::string> out;
        for (const auto& c : officialCurrencies()) out.push_back(c.name);
        return out;
    }();
    return keys;
}

const std::vector<std::string>& currencyUpdateTimeKeys() {
    static const std::vector<std::string> keys = [] {
        std::vector<std::string> out;
        for (const auto& c : officialCurrencies()) {
            if (c.id == kCurrencyGold || c.id == kCurrencyGemPaid || c.id == kCurrencyGemBonus || c.id == kCurrencyGem) continue;
            out.push_back(c.name);
        }
        return out;
    }();
    return keys;
}

const std::vector<int>& currencyKeyIds() {
    static const std::vector<int> ids = [] {
        std::vector<int> out;
        for (const auto& c : officialCurrencies()) out.push_back(c.id);
        return out;
    }();
    return ids;
}

const std::vector<int>& currencyUpdateTimeKeyIds() {
    static const std::vector<int> ids = [] {
        std::vector<int> out;
        for (const auto& c : officialCurrencies()) {
            if (c.id == kCurrencyGold || c.id == kCurrencyGemPaid || c.id == kCurrencyGemBonus || c.id == kCurrencyGem) continue;
            out.push_back(c.id);
        }
        return out;
    }();
    return ids;
}

void ensureCurrencyDefaults(CurrencyRow& row, int64_t nowUnix) {
    if (nowUnix <= 0) nowUnix = unixNow();
    for (const auto& c : officialCurrencies()) {
        if (row.currency.find(c.id) == row.currency.end()) row.currency[c.id] = 0;
    }
    for (int id : currencyUpdateTimeKeyIds()) {
        if (row.updateTime.find(id) == row.updateTime.end()) row.updateTime[id] = nowUnix;
    }
    if (row.currency.find(kCurrencyGem) != row.currency.end()) {
        row.currency[kCurrencyGem] = row.currency[kCurrencyGemPaid] + row.currency[kCurrencyGemBonus];
    }
}

ojson currencyDictJson(const std::map<int64_t, int64_t>& currency) {
    ojson j = ojson::object();
    for (const auto& c : officialCurrencies()) {
        auto it = currency.find(c.id);
        j[c.name] = (it == currency.end() ? 0 : it->second);
    }
    return j;
}

ojson updateTimeDictJson(const std::map<int64_t, int64_t>& updateTime, int64_t nowUnix) {
    ojson j = ojson::object();
    for (int id : currencyUpdateTimeKeyIds()) {
        auto it = updateTime.find(id);
        int64_t t = (it == updateTime.end() ? nowUnix : it->second);
        j[currencyTypeName(id)] = formatDate(t);
    }
    return j;
}

ojson accountCurrencyDBJson(int64_t accountLevel, const CurrencyRow& row, int64_t nowUnix) {
    ojson j = ojson::object();
    if (accountLevel != 0) j["AccountLevel"] = accountLevel;
    j["AcademyLocationRankSum"] = row.academyLocationRankSum;
    j["CurrencyDict"] = currencyDictJson(row.currency);
    j["UpdateTimeDict"] = updateTimeDictJson(row.updateTime, nowUnix);
    return j;
}

ojson accountDBJson(const AccountRow& a) {
    ojson j = ojson::object();
    if (a.serverId != 0) j["ServerId"] = a.serverId;
    if (a.nickname) j["Nickname"] = *a.nickname;
    if (a.callName) j["CallName"] = *a.callName;
    if (a.callNameKatakana) j["CallNameKatakana"] = *a.callNameKatakana;
    if (a.callNameKorean) j["CallNameKorean"] = *a.callNameKorean;
    if (a.devId) j["DevId"] = *a.devId;
    if (a.state != 0) j["State"] = a.state;
    if (a.level != 0) j["Level"] = a.level;
    if (a.exp != 0) j["Exp"] = a.exp;
    if (a.comment) j["Comment"] = *a.comment;
    if (a.lobbyMode != 0) j["LobbyMode"] = a.lobbyMode;
    if (a.representCharacterServerId != 0) j["RepresentCharacterServerId"] = a.representCharacterServerId;
    if (a.memoryLobbyUniqueId != 0) j["MemoryLobbyUniqueId"] = a.memoryLobbyUniqueId;
    if (a.lastConnectTime != 0) j["LastConnectTime"] = formatDate(a.lastConnectTime);
    if (a.birthDay != 0) j["BirthDay"] = formatDate(a.birthDay);
    if (a.callNameUpdateTime != 0) j["CallNameUpdateTime"] = formatDate(a.callNameUpdateTime);
    if (a.publisherAccountId != 0) j["PublisherAccountId"] = a.publisherAccountId;
    j["RetentionDays"] = a.retentionDays;
    if (a.vipLevel) j["VIPLevel"] = *a.vipLevel;
    if (a.createDate != 0) j["CreateDate"] = formatDate(a.createDate);
    if (a.unreadMailCount) j["UnReadMailCount"] = *a.unreadMailCount;
    if (a.linkRewardDate) j["LinkRewardDate"] = formatDate(*a.linkRewardDate);
    if (a.lastReturningDate) j["LastReturningDate"] = formatDate(*a.lastReturningDate);
    return j;
}

ojson itemDBJson(const ItemRow& r) {
    ojson j = ojson::object();
    j["Type"] = kParcelItem;
    if (r.serverId != 0) j["ServerId"] = r.serverId;
    if (r.uniqueId != 0) j["UniqueId"] = r.uniqueId;
    if (r.stackCount != 0) j["StackCount"] = r.stackCount;
    return j;
}

ojson equipmentDBJson(const EquipmentRow& r) {
    ojson j = ojson::object();
    j["Type"] = kParcelEquipment;
    if (r.level != 0) j["Level"] = r.level;
    if (r.exp != 0) j["Exp"] = r.exp;
    if (r.tier != 0) j["Tier"] = r.tier;
    if (r.boundCharacterServerId != 0) j["BoundCharacterServerId"] = r.boundCharacterServerId;
    if (r.serverId != 0) j["ServerId"] = r.serverId;
    if (r.uniqueId != 0) j["UniqueId"] = r.uniqueId;
    if (r.stackCount != 0) j["StackCount"] = r.stackCount;
    return j;
}

ojson characterDBJson(const CharacterRow& r) {
    ojson j = ojson::object();
    j["Type"] = kParcelCharacter;
    if (r.serverId != 0) j["ServerId"] = r.serverId;
    if (r.uniqueId != 0) j["UniqueId"] = r.uniqueId;
    if (r.starGrade != 0) j["StarGrade"] = r.starGrade;
    if (r.level != 0) j["Level"] = r.level;
    if (r.exp != 0) j["Exp"] = r.exp;
    if (r.favorRank != 0) j["FavorRank"] = r.favorRank;
    if (r.favorExp != 0) j["FavorExp"] = r.favorExp;
    if (r.publicSkillLevel != 0) j["PublicSkillLevel"] = r.publicSkillLevel;
    if (r.exSkillLevel != 0) j["ExSkillLevel"] = r.exSkillLevel;
    if (r.passiveSkillLevel != 0) j["PassiveSkillLevel"] = r.passiveSkillLevel;
    if (r.extraPassiveSkillLevel != 0) j["ExtraPassiveSkillLevel"] = r.extraPassiveSkillLevel;
    if (r.leaderSkillLevel != 0) j["LeaderSkillLevel"] = r.leaderSkillLevel;
    if (r.isFavorite) j["IsFavorite"] = true;
    ojson slots = ojson::array();
    bool parsed = false;
    try {
        json v = json::parse(r.equipmentServerIdsJson);
        if (v.is_array() && v.size() == 3) {
            for (const auto& e : v) {
                if (!e.is_number_integer()) { parsed = false; slots = ojson::array(); break; }
                slots.push_back(e.get<int64_t>());
                parsed = true;
            }
        }
    } catch (...) {
        parsed = false;
    }
    if (!parsed) {
        slots = ojson::array({0, 0, 0});
    }
    j["EquipmentServerIds"] = slots;
    ojson potential = ojson::object();
    potential["1"] = 0;
    potential["2"] = 0;
    potential["3"] = 0;
    j["PotentialStats"] = potential;
    ojson engrave = ojson::object();
    engrave["1"] = 0;
    engrave["2"] = 0;
    engrave["3"] = 0;
    j["EngraveFlagByTreeType"] = engrave;
    return j;
}

ojson memoryLobbyDBJson(int64_t uniqueId) {
    ojson j = ojson::object();
    j["Type"] = kParcelMemoryLobby;
    if (uniqueId != 0) j["MemoryLobbyUniqueId"] = uniqueId;
    return j;
}

ojson parcelInfoJson(int parcelType, int64_t id, int64_t amount) {
    ojson key = ojson::object();
    if (parcelType != 0) key["Type"] = parcelType;
    if (id != 0) key["Id"] = id;
    ojson j = ojson::object();
    j["Key"] = key;
    if (amount != 0) j["Amount"] = amount;
    ojson multiplier = ojson::object();
    multiplier["rawValue"] = 10000;
    j["Multiplier"] = multiplier;
    ojson probability = ojson::object();
    probability["rawValue"] = 10000;
    j["Probability"] = probability;
    return j;
}

namespace {

ojson localizedJson(const std::string& v) {
    ojson o = ojson::object();
    o["Kr"] = v;
    o["En"] = v;
    o["Th"] = v;
    o["Tw"] = v;
    return o;
}

} // namespace

ojson mailDBJson(const MailRow& m) {
    ojson j = ojson::object();
    j["ServerId"] = m.serverId;
    j["AccountServerId"] = m.accountId;
    if (m.type != 0) j["Type"] = m.type;
    if (m.uniqueId != 0) j["UniqueId"] = m.uniqueId;
    j["Sender"] = m.sender;
    ojson locSender = localizedJson(m.sender);
    if (m.localizedSenderJson) {
        try {
            json v = json::parse(*m.localizedSenderJson);
            if (v.is_object()) {
                for (const char* k : {"Kr", "En", "Th", "Tw"}) {
                    if (v.contains(k) && v[k].is_string()) locSender[k] = v[k].get<std::string>();
                }
            }
        } catch (...) {
        }
    }
    j["LocalizedSender"] = locSender;
    j["Comment"] = m.comment;
    ojson locComment = localizedJson("");
    if (m.localizedCommentJson) {
        try {
            json v = json::parse(*m.localizedCommentJson);
            if (v.is_object()) {
                for (const char* k : {"Kr", "En", "Th", "Tw"}) {
                    if (v.contains(k) && v[k].is_string()) locComment[k] = v[k].get<std::string>();
                }
            }
        } catch (...) {
        }
    }
    j["LocalizedComment"] = locComment;
    if (m.sendDate != 0) j["SendDate"] = formatDate(m.sendDate);
    if (m.receiptDate != 0) j["ReceiptDate"] = formatDate(m.receiptDate);
    if (m.expireDate != 0) j["ExpireDate"] = formatDate(m.expireDate);
    if (m.orderId && *m.orderId != 0) j["OrderId"] = *m.orderId;
    if (m.productId && *m.productId != 0) j["ProductId"] = *m.productId;
    if (m.isCash) j["IsCashMail"] = true;
    auto parcels = parseParcelRequests(m.parcelInfosJson);
    if (!parcels.empty()) {
        ojson arr = ojson::array();
        for (const auto& p : parcels) arr.push_back(parcelInfoJson(p.type, p.id, p.amount));
        j["ParcelInfos"] = arr;
    }
    return j;
}

ojson sessionKeyJson(int64_t accountId, const std::string& token) {
    ojson j = ojson::object();
    if (accountId != 0) j["AccountServerId"] = accountId;
    if (!token.empty()) j["MxToken"] = token;
    return j;
}

std::string serializeParcelRequests(const std::vector<ParcelRequest>& parcels) {
    ojson arr = ojson::array();
    for (const auto& p : parcels) {
        ojson o = ojson::object();
        o["type"] = p.type;
        o["id"] = p.id;
        o["amount"] = p.amount;
        arr.push_back(o);
    }
    return arr.dump();
}

std::vector<ParcelRequest> parseParcelRequests(const std::string& text) {
    std::vector<ParcelRequest> out;
    if (trimCopy(text).empty()) return out;
    try {
        json v = json::parse(text);
        if (!v.is_array()) return out;
        for (const auto& e : v) {
            if (!e.is_object()) continue;
            ParcelRequest p;
            auto findKey = [&](const char* a, const char* b) -> const json* {
                if (e.contains(a)) return &e[a];
                if (b && e.contains(b)) return &e[b];
                return nullptr;
            };
            const json* tv = findKey("type", "Type");
            if (!tv) tv = findKey("parcelType", "ParcelType");
            if (!tv) continue;
            auto tp = parseParcelType(*tv);
            if (!tp) continue;
            p.type = *tp;
            const json* iv = findKey("id", "Id");
            if (!iv) iv = findKey("uniqueId", "UniqueId");
            if (!iv) continue;
            if (p.type == kParcelCurrency) {
                auto cid = parseCurrencyType(*iv);
                if (!cid) continue;
                p.id = *cid;
            } else if (!parseInt64(*iv, p.id)) {
                continue;
            }
            const json* av = findKey("amount", "Amount");
            if (av) parseInt64(*av, p.amount);
            out.push_back(p);
        }
    } catch (...) {
    }
    return out;
}

ojson settleParcels(Storage& storage, int64_t accountId, const std::vector<ParcelRequest>& parcels, int64_t nowUnix) {
    if (nowUnix <= 0) nowUnix = unixNow();
    auto account = storage.accountById(accountId);
    int64_t accountLevel = account ? account->level : 1;
    CurrencyRow currency = storage.getCurrency(accountId, nowUnix);
    ensureCurrencyDefaults(currency, nowUnix);

    std::map<std::pair<int, int64_t>, int64_t> aggregated;
    for (const auto& p : parcels) {
        aggregated[{p.type, p.id}] += p.amount;
    }

    ojson characterDBs = ojson::array();
    ojson characterNewUniqueIds = ojson::array();
    ojson displaySequence = ojson::array();
    ojson equipmentDBs = ojson::object();
    ojson itemDBs = ojson::object();
    ojson memoryLobbyDBs = ojson::array();
    ojson memoryLobbyIds = ojson::array();
    ojson parcelForMission = ojson::array();
    ojson removedEquipmentIds = ojson::array();
    ojson removedItemIds = ojson::array();

    bool currencyChanged = false;

    for (const auto& kv : aggregated) {
        int type = kv.first.first;
        int64_t id = kv.first.second;
        int64_t amount = kv.second;
        if (amount == 0) continue;
        bool handled = false;

        if (type == kParcelItem) {
            auto existing = storage.findItem(accountId, id);
            if (existing) {
                int64_t newStack = existing->stackCount + amount;
                if (newStack <= 0) {
                    storage.deleteItem(accountId, existing->serverId);
                    removedItemIds.push_back(existing->serverId);
                } else {
                    ItemRow row = *existing;
                    row.stackCount = newStack;
                    storage.updateItem(row);
                    itemDBs[std::to_string(row.serverId)] = itemDBJson(row);
                }
            } else if (amount > 0) {
                ItemRow row;
                row.accountId = accountId;
                row.uniqueId = id;
                row.stackCount = amount;
                if (storage.insertItem(row) != 0) {
                    itemDBs[std::to_string(row.serverId)] = itemDBJson(row);
                }
            }
            handled = true;
        } else if (type == kParcelEquipment) {
            auto existing = storage.findEquipment(accountId, id);
            if (existing) {
                int64_t newStack = existing->stackCount + amount;
                if (newStack <= 0) {
                    storage.deleteEquipment(accountId, existing->serverId);
                    removedEquipmentIds.push_back(existing->serverId);
                } else {
                    EquipmentRow row = *existing;
                    row.stackCount = newStack;
                    storage.updateEquipment(row);
                    equipmentDBs[std::to_string(row.serverId)] = equipmentDBJson(row);
                }
            } else if (amount > 0) {
                EquipmentRow row;
                row.accountId = accountId;
                row.uniqueId = id;
                row.stackCount = amount;
                if (storage.insertEquipment(row) != 0) {
                    equipmentDBs[std::to_string(row.serverId)] = equipmentDBJson(row);
                }
            }
            handled = true;
        } else if (type == kParcelCharacter) {
            auto existing = storage.findCharacterByUnique(accountId, id);
            if (!existing && amount > 0) {
                CharacterRow row;
                row.accountId = accountId;
                row.uniqueId = id;
                row.starGrade = 1;
                row.level = 1;
                row.exp = 0;
                row.favorRank = 1;
                row.publicSkillLevel = 1;
                row.exSkillLevel = 1;
                row.passiveSkillLevel = 1;
                row.extraPassiveSkillLevel = 1;
                row.leaderSkillLevel = 1;
                if (storage.insertCharacter(row) != 0) {
                    characterDBs.push_back(characterDBJson(row));
                    characterNewUniqueIds.push_back(row.uniqueId);
                }
            }
            handled = true;
        } else if (type == kParcelMemoryLobby) {
            if (amount > 0 && !storage.hasMemoryLobby(accountId, id)) {
                storage.insertMemoryLobby(accountId, id);
                memoryLobbyDBs.push_back(memoryLobbyDBJson(id));
                memoryLobbyIds.push_back(id);
            }
            handled = true;
        } else if (type == kParcelCurrency) {
            int currencyId = static_cast<int>(id);
            bool validCurrency = currencyId == kCurrencyGem || !currencyTypeName(currencyId).empty();
            if (validCurrency) {
                if (currencyId == kCurrencyGem) currencyId = kCurrencyGemPaid;
                currency.currency[currencyId] += amount;
                for (int k : currencyUpdateTimeKeyIds()) {
                    if (k == currencyId) {
                        currency.updateTime[currencyId] = nowUnix;
                        break;
                    }
                }
                currencyChanged = true;
                handled = true;
            }
        } else if (type == kParcelAccountExp || type == kParcelCharacterExp) {
            handled = true;
        }

        if (!handled) continue;
        ojson info = parcelInfoJson(type, id, amount);
        parcelForMission.push_back(info);
        if (type != kParcelAccountExp && type != kParcelCharacterExp) {
            displaySequence.push_back(info);
        }
    }

    if (currencyChanged) {
        currency.currency[kCurrencyGem] = currency.currency[kCurrencyGemPaid] + currency.currency[kCurrencyGemBonus];
        currency.updateTime[kCurrencyGem] = nowUnix;
        storage.saveCurrency(accountId, currency);
    }

    ojson result = ojson::object();
    result["AccountCurrencyDB"] = accountCurrencyDBJson(accountLevel, currency, nowUnix);
    if (!characterDBs.empty()) result["CharacterDBs"] = characterDBs;
    if (!characterNewUniqueIds.empty()) result["CharacterNewUniqueIds"] = characterNewUniqueIds;
    if (!displaySequence.empty()) result["DisplaySequence"] = displaySequence;
    if (!equipmentDBs.empty()) result["EquipmentDBs"] = equipmentDBs;
    if (!itemDBs.empty()) result["ItemDBs"] = itemDBs;
    if (!memoryLobbyDBs.empty()) {
        result["MemoryLobbyDBs"] = memoryLobbyDBs;
        result["MemoryLobbyIds"] = memoryLobbyIds;
    }
    if (!parcelForMission.empty()) result["ParcelForMission"] = parcelForMission;
    if (!removedEquipmentIds.empty()) result["RemovedEquipmentIds"] = removedEquipmentIds;
    if (!removedItemIds.empty()) result["RemovedItemIds"] = removedItemIds;
    return result;
}

} // namespace millennium
