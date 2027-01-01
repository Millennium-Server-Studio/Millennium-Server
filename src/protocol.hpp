#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "storage.hpp"
#include "util.hpp"

namespace millennium {

// Protocol ids
constexpr int kProtocolError = -1;
constexpr int kProtocolNone = 0;
constexpr int kProtocolSystemVersion = 1;
constexpr int kProtocolSessionInfo = 2;
constexpr int kProtocolNetworkTimeSync = 3;
constexpr int kProtocolNetworkTimeSyncReply = 4;

// Parcel types
constexpr int kParcelNone = 0;
constexpr int kParcelCharacter = 1;
constexpr int kParcelCurrency = 2;
constexpr int kParcelEquipment = 3;
constexpr int kParcelItem = 4;
constexpr int kParcelMemoryLobby = 8;
constexpr int kParcelAccountExp = 9;
constexpr int kParcelCharacterExp = 10;

// Currency ids
constexpr int kCurrencyGold = 1;
constexpr int kCurrencyGemPaid = 2;
constexpr int kCurrencyGemBonus = 3;
constexpr int kCurrencyGem = 4;

// Server notification flags
constexpr int64_t kNoticeNewMailArrived = 4;
constexpr int64_t kNoticeHasUnreadMail = 8;
constexpr int64_t kNoticeNewToastDetected = 16;
constexpr int64_t kNoticeServerMaintenance = 256;
constexpr int64_t kNoticeInventoryFullRewardMail = 1024;
constexpr int64_t kNoticeCanReceiveClanAttendanceReward = 2048;
constexpr int64_t kNoticeHasUnreadSemiPermanentMail = 262144;

// Error codes
constexpr int kErrInvalidPacket = 1;
constexpr int kErrInvalidProtocol = 2;
constexpr int kErrInvalidSession = 3;
constexpr int kErrInvalidVersion = 4;
constexpr int kErrInternalServerError = 5;
constexpr int kErrInvalidToken = 7;
constexpr int kErrAccountNotFound = 14;
constexpr int kErrServerFailedToHandleRequest = 500;
constexpr int kErrAccountNicknameEmptyString = 1005;
constexpr int kErrAccountNicknameWithInvalidLength = 1008;
constexpr int kErrEnterTicketInvalid = 1020;
constexpr int kErrMailReceiveRequestInvalid = 7000;

std::optional<int> parseProtocolId(const json& value);
std::string protocolName(int id);
std::optional<int> parseParcelType(const json& value);
std::optional<int> parseCurrencyType(const json& value);
std::string currencyTypeName(int id);

// Fixed official dictionaries
const std::vector<std::string>& staticOpenConditionKeys();
const std::vector<int>& staticOpenConditionValues();
const std::vector<std::string>& currencyKeys();
const std::vector<std::string>& currencyUpdateTimeKeys();
const std::vector<int>& currencyKeyIds();
const std::vector<int>& currencyUpdateTimeKeyIds();

struct NamedCurrency {
    const char* name;
    int id;
};
const std::vector<NamedCurrency>& officialCurrencies();

struct NamedParcelType {
    const char* name;
    int id;
};
const std::vector<NamedParcelType>& parcelTypeNames();

// Serializers
void ensureCurrencyDefaults(CurrencyRow& row, int64_t nowUnix);
ojson currencyDictJson(const std::map<int64_t, int64_t>& currency);
ojson updateTimeDictJson(const std::map<int64_t, int64_t>& updateTime, int64_t nowUnix);
ojson accountCurrencyDBJson(int64_t accountLevel, const CurrencyRow& row, int64_t nowUnix);
ojson accountDBJson(const AccountRow& a);
ojson itemDBJson(const ItemRow& r);
ojson equipmentDBJson(const EquipmentRow& r);
ojson characterDBJson(const CharacterRow& r);
ojson memoryLobbyDBJson(int64_t uniqueId);
ojson parcelInfoJson(int parcelType, int64_t id, int64_t amount);
ojson mailDBJson(const MailRow& m);
ojson sessionKeyJson(int64_t accountId, const std::string& token);

// Parcel requests
struct ParcelRequest {
    int type = 0;
    int64_t id = 0;
    int64_t amount = 0;
};

std::string serializeParcelRequests(const std::vector<ParcelRequest>& parcels);
std::vector<ParcelRequest> parseParcelRequests(const std::string& text);

// Parcel settlement: settles rewards into storage and returns the wire ParcelResultDB.
ojson settleParcels(Storage& storage, int64_t accountId, const std::vector<ParcelRequest>& parcels, int64_t nowUnix);

} // namespace millennium
