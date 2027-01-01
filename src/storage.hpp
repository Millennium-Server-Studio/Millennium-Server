#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "util.hpp"

struct sqlite3;

namespace millennium {

struct AccountRow {
    int64_t serverId = 0;
    int64_t publisherAccountId = 0;
    std::optional<std::string> nickname;
    std::optional<std::string> callName;
    std::optional<std::string> callNameKatakana;
    std::optional<std::string> callNameKorean;
    std::optional<std::string> devId;
    int64_t state = 1;
    int64_t level = 1;
    int64_t exp = 0;
    std::optional<std::string> comment;
    int64_t lobbyMode = 0;
    int64_t representCharacterServerId = 0;
    int64_t memoryLobbyUniqueId = 0;
    int64_t lastConnectTime = 0;
    int64_t birthDay = 0;
    int64_t callNameUpdateTime = 0;
    int64_t retentionDays = 0;
    std::optional<int64_t> vipLevel;
    int64_t createDate = 0;
    std::optional<int64_t> unreadMailCount;
    std::optional<int64_t> linkRewardDate;
    std::optional<int64_t> lastReturningDate;
    std::optional<std::string> optionJson;
    std::optional<std::string> tutorialJson;
    bool newMailPending = false;
    int64_t forcedFlags = 0;
    int64_t birthdayMailYear = 0;
    std::optional<std::string> levelRewardClaimedJson;
};

struct MailRow {
    int64_t serverId = 0;
    int64_t accountId = 0;
    int64_t type = 0;
    int64_t uniqueId = -1;
    std::string sender = "Arona";
    std::string comment;
    std::optional<std::string> localizedSenderJson;
    std::optional<std::string> localizedCommentJson;
    int64_t sendDate = 0;
    int64_t receiptDate = 0;
    int64_t expireDate = 0;
    std::optional<int64_t> orderId;
    std::optional<int64_t> productId;
    bool isCash = false;
    bool isSemi = false;
    std::string parcelInfosJson = "[]";
};

struct ItemRow {
    int64_t serverId = 0;
    int64_t accountId = 0;
    int64_t uniqueId = 0;
    int64_t stackCount = 0;
};

struct EquipmentRow {
    int64_t serverId = 0;
    int64_t accountId = 0;
    int64_t uniqueId = 0;
    int64_t stackCount = 0;
    int64_t level = 0;
    int64_t exp = 0;
    int64_t tier = 0;
    int64_t boundCharacterServerId = 0;
};

struct CharacterRow {
    int64_t serverId = 0;
    int64_t accountId = 0;
    int64_t uniqueId = 0;
    int64_t starGrade = 1;
    int64_t level = 1;
    int64_t exp = 0;
    int64_t favorRank = 1;
    int64_t favorExp = 0;
    int64_t publicSkillLevel = 1;
    int64_t exSkillLevel = 1;
    int64_t passiveSkillLevel = 1;
    int64_t extraPassiveSkillLevel = 1;
    int64_t leaderSkillLevel = 1;
    bool isFavorite = false;
    std::string equipmentServerIdsJson = "[0,0,0]";
};

struct CurrencyRow {
    std::map<int64_t, int64_t> currency;
    std::map<int64_t, int64_t> updateTime;
    int64_t academyLocationRankSum = 1;
};

struct EchelonRecord {
    int64_t echelonType = 0;
    int64_t echelonNumber = 0;
    int64_t extensionType = 0;
    std::string json;
};

class Storage {
public:
    Storage() = default;
    ~Storage();
    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    bool open(const std::string& path, std::string& err);
    void close();

    // Transactions hold the storage lock until commit/rollback.
    void beginTransaction();
    void commitTransaction();
    void rollbackTransaction();

    // Accounts
    std::optional<AccountRow> accountById(int64_t id);
    std::optional<AccountRow> accountByPublisher(int64_t publisherId);
    std::vector<AccountRow> listAccounts();
    int64_t createAccount(int64_t publisherId, int64_t now);
    void saveAccount(const AccountRow& a);
    void resetAccount(int64_t accountId, int64_t now);

    // Publisher accounts
    void setPublisherToken(int64_t publisherId, const std::string& token);

    // Sessions
    std::optional<int64_t> authenticateSession(int64_t accountId, const std::string& token, int64_t now);
    void upsertSession(int64_t accountId, const std::string& token, int64_t now);
    void deleteSession(int64_t accountId);
    std::optional<std::string> sessionToken(int64_t accountId);

    // Currency
    CurrencyRow getCurrency(int64_t accountId, int64_t now);
    void saveCurrency(int64_t accountId, const CurrencyRow& c);

    // Mails
    std::vector<MailRow> listMails(int64_t accountId, bool includeSemi);
    std::optional<MailRow> getMail(int64_t accountId, int64_t serverId);
    int64_t insertMail(MailRow& row);
    void updateMail(const MailRow& row);
    void deleteMail(int64_t accountId, int64_t serverId);
    int64_t countValidUnread(int64_t accountId, int64_t now, bool semi);
    void setNewMailPending(int64_t accountId, bool pending);
    bool consumeNewMailPending(int64_t accountId);

    // Items
    std::vector<ItemRow> listItems(int64_t accountId);
    std::optional<ItemRow> findItem(int64_t accountId, int64_t uniqueId);
    int64_t insertItem(ItemRow& row);
    void updateItem(const ItemRow& row);
    void deleteItem(int64_t accountId, int64_t serverId);

    // Equipment
    std::vector<EquipmentRow> listEquipment(int64_t accountId);
    std::optional<EquipmentRow> findEquipment(int64_t accountId, int64_t uniqueId);
    int64_t insertEquipment(EquipmentRow& row);
    void updateEquipment(const EquipmentRow& row);
    void deleteEquipment(int64_t accountId, int64_t serverId);

    // Characters
    std::vector<CharacterRow> listCharacters(int64_t accountId);
    std::optional<CharacterRow> findCharacterByUnique(int64_t accountId, int64_t uniqueId);
    std::optional<CharacterRow> findCharacterByServerId(int64_t accountId, int64_t serverId);
    int64_t insertCharacter(CharacterRow& row);
    void updateCharacter(const CharacterRow& row);

    // Memory lobbies
    std::vector<int64_t> listMemoryLobbies(int64_t accountId);
    bool hasMemoryLobby(int64_t accountId, int64_t uniqueId);
    void insertMemoryLobby(int64_t accountId, int64_t uniqueId);

    // Echelons
    std::vector<EchelonRecord> listEchelons(int64_t accountId);
    void saveEchelon(int64_t accountId, const EchelonRecord& rec);

private:
    sqlite3* db_ = nullptr;
    std::recursive_mutex mutex_;
    bool execLocked(const std::string& sql);
    void initSchemaLocked();
};

} // namespace millennium
