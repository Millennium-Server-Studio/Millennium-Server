#include "storage.hpp"

#include <sqlite3.h>

#include <cstring>
#include <mutex>
#include <stdexcept>

namespace millennium {

namespace {

class Stmt {
public:
    Stmt(sqlite3* db, const std::string& sql) {
        if (sqlite3_prepare_v2(db, sql.c_str(), static_cast<int>(sql.size()), &stmt_, nullptr) != SQLITE_OK) {
            stmt_ = nullptr;
        }
    }
    ~Stmt() {
        if (stmt_) sqlite3_finalize(stmt_);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;

    bool ok() const { return stmt_ != nullptr; }
    sqlite3_stmt* raw() { return stmt_; }

    void bindInt(int idx, int64_t v) { sqlite3_bind_int64(stmt_, idx, v); }
    void bindText(int idx, const std::string& v) {
        sqlite3_bind_text(stmt_, idx, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
    }
    void bindOptText(int idx, const std::optional<std::string>& v) {
        if (v) bindText(idx, *v);
        else sqlite3_bind_null(stmt_, idx);
    }
    void bindOptInt(int idx, const std::optional<int64_t>& v) {
        if (v) bindInt(idx, *v);
        else sqlite3_bind_null(stmt_, idx);
    }
    bool step() { return sqlite3_step(stmt_) == SQLITE_ROW; }
    bool done() {
        int rc = sqlite3_step(stmt_);
        sqlite3_reset(stmt_);
        return rc == SQLITE_DONE;
    }

    int64_t colInt(int idx) const { return sqlite3_column_int64(stmt_, idx); }
    bool colIsNull(int idx) const { return sqlite3_column_type(stmt_, idx) == SQLITE_NULL; }
    std::optional<int64_t> colOptInt(int idx) const {
        if (colIsNull(idx)) return std::nullopt;
        return colInt(idx);
    }
    std::string colText(int idx) const {
        const unsigned char* p = sqlite3_column_text(stmt_, idx);
        int len = sqlite3_column_bytes(stmt_, idx);
        if (!p) return "";
        return std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(len));
    }
    std::optional<std::string> colOptText(int idx) const {
        if (colIsNull(idx)) return std::nullopt;
        return colText(idx);
    }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

int64_t lastInsertId(sqlite3* db) { return sqlite3_last_insert_rowid(db); }

void bindAccountFields(Stmt& s, const AccountRow& a, int start) {
    if (a.nickname) sqlite3_bind_text(s.raw(), start + 0, a.nickname->data(), static_cast<int>(a.nickname->size()), SQLITE_TRANSIENT);
    else sqlite3_bind_null(s.raw(), start + 0);
    s.bindOptText(start + 1, a.callName);
    s.bindOptText(start + 2, a.callNameKatakana);
    s.bindOptText(start + 3, a.callNameKorean);
    s.bindOptText(start + 4, a.devId);
    s.bindInt(start + 5, a.state);
    s.bindInt(start + 6, a.level);
    s.bindInt(start + 7, a.exp);
    s.bindOptText(start + 8, a.comment);
    s.bindInt(start + 9, a.lobbyMode);
    s.bindInt(start + 10, a.representCharacterServerId);
    s.bindInt(start + 11, a.memoryLobbyUniqueId);
    s.bindInt(start + 12, a.lastConnectTime);
    s.bindInt(start + 13, a.birthDay);
    s.bindInt(start + 14, a.callNameUpdateTime);
    s.bindInt(start + 15, a.retentionDays);
    s.bindOptInt(start + 16, a.vipLevel);
    s.bindInt(start + 17, a.createDate);
    s.bindOptInt(start + 18, a.unreadMailCount);
    s.bindOptInt(start + 19, a.linkRewardDate);
    s.bindOptInt(start + 20, a.lastReturningDate);
    s.bindOptText(start + 21, a.optionJson);
    s.bindOptText(start + 22, a.tutorialJson);
    s.bindInt(start + 23, a.newMailPending ? 1 : 0);
    s.bindInt(start + 24, a.forcedFlags);
    s.bindInt(start + 25, a.birthdayMailYear);
    s.bindOptText(start + 26, a.levelRewardClaimedJson);
}

AccountRow readAccount(Stmt& s) {
    AccountRow a;
    a.serverId = s.colInt(0);
    a.publisherAccountId = s.colInt(1);
    a.nickname = s.colOptText(2);
    a.callName = s.colOptText(3);
    a.callNameKatakana = s.colOptText(4);
    a.callNameKorean = s.colOptText(5);
    a.devId = s.colOptText(6);
    a.state = s.colInt(7);
    a.level = s.colInt(8);
    a.exp = s.colInt(9);
    a.comment = s.colOptText(10);
    a.lobbyMode = s.colInt(11);
    a.representCharacterServerId = s.colInt(12);
    a.memoryLobbyUniqueId = s.colInt(13);
    a.lastConnectTime = s.colInt(14);
    a.birthDay = s.colInt(15);
    a.callNameUpdateTime = s.colInt(16);
    a.retentionDays = s.colInt(17);
    a.vipLevel = s.colOptInt(18);
    a.createDate = s.colInt(19);
    a.unreadMailCount = s.colOptInt(20);
    a.linkRewardDate = s.colOptInt(21);
    a.lastReturningDate = s.colOptInt(22);
    a.optionJson = s.colOptText(23);
    a.tutorialJson = s.colOptText(24);
    a.newMailPending = s.colInt(25) != 0;
    a.forcedFlags = s.colInt(26);
    a.birthdayMailYear = s.colInt(27);
    a.levelRewardClaimedJson = s.colOptText(28);
    return a;
}

const char* kAccountColumns =
    "server_id, publisher_account_id, nickname, call_name, call_name_katakana, call_name_korean, dev_id, "
    "state, level, exp, comment, lobby_mode, represent_character_server_id, memory_lobby_unique_id, "
    "last_connect_time, birth_day, call_name_update_time, retention_days, vip_level, create_date, "
    "unread_mail_count, link_reward_date, last_returning_date, option_json, tutorial_json, new_mail_pending, "
    "forced_flags, birthday_mail_year, level_reward_claimed_json";

MailRow readMail(Stmt& s) {
    MailRow m;
    m.serverId = s.colInt(0);
    m.accountId = s.colInt(1);
    m.type = s.colInt(2);
    m.uniqueId = s.colInt(3);
    m.sender = s.colText(4);
    m.comment = s.colText(5);
    m.localizedSenderJson = s.colOptText(6);
    m.localizedCommentJson = s.colOptText(7);
    m.sendDate = s.colInt(8);
    m.receiptDate = s.colInt(9);
    m.expireDate = s.colInt(10);
    m.orderId = s.colOptInt(11);
    m.productId = s.colOptInt(12);
    m.isCash = s.colInt(13) != 0;
    m.isSemi = s.colInt(14) != 0;
    m.parcelInfosJson = s.colText(15);
    return m;
}

const char* kMailColumns =
    "server_id, account_id, type, unique_id, sender, comment, localized_sender_json, localized_comment_json, "
    "send_date, receipt_date, expire_date, order_id, product_id, is_cash, is_semi, parcel_infos_json";

} // namespace

Storage::~Storage() { close(); }

bool Storage::open(const std::string& path, std::string& err) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (db_) { sqlite3_close(db_); db_ = nullptr; }
    int rc = sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
    if (rc != SQLITE_OK) {
        err = db_ ? sqlite3_errmsg(db_) : "无法打开数据库";
        if (db_) { sqlite3_close(db_); db_ = nullptr; }
        return false;
    }
    sqlite3_busy_timeout(db_, 5000);
    execLocked("PRAGMA journal_mode=WAL;");
    execLocked("PRAGMA synchronous=NORMAL;");
    execLocked("PRAGMA foreign_keys=OFF;");
    initSchemaLocked();
    return true;
}

void Storage::close() {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool Storage::execLocked(const std::string& sql) {
    if (!db_) return false;
    char* msg = nullptr;
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &msg);
    if (msg) sqlite3_free(msg);
    return rc == SQLITE_OK;
}

void Storage::initSchemaLocked() {
    execLocked(
        "CREATE TABLE IF NOT EXISTS accounts ("
        "server_id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "publisher_account_id INTEGER NOT NULL DEFAULT 0,"
        "nickname TEXT, call_name TEXT, call_name_katakana TEXT, call_name_korean TEXT, dev_id TEXT,"
        "state INTEGER NOT NULL DEFAULT 1, level INTEGER NOT NULL DEFAULT 1, exp INTEGER NOT NULL DEFAULT 0,"
        "comment TEXT, lobby_mode INTEGER NOT NULL DEFAULT 0, represent_character_server_id INTEGER NOT NULL DEFAULT 0,"
        "memory_lobby_unique_id INTEGER NOT NULL DEFAULT 0, last_connect_time INTEGER NOT NULL DEFAULT 0,"
        "birth_day INTEGER NOT NULL DEFAULT 0, call_name_update_time INTEGER NOT NULL DEFAULT 0,"
        "retention_days INTEGER NOT NULL DEFAULT 0, vip_level INTEGER, create_date INTEGER NOT NULL DEFAULT 0,"
        "unread_mail_count INTEGER, link_reward_date INTEGER, last_returning_date INTEGER,"
        "option_json TEXT, tutorial_json TEXT, new_mail_pending INTEGER NOT NULL DEFAULT 0,"
        "forced_flags INTEGER NOT NULL DEFAULT 0, birthday_mail_year INTEGER NOT NULL DEFAULT 0,"
        "level_reward_claimed_json TEXT);"
        "CREATE TABLE IF NOT EXISTS publisher_accounts (publisher_account_id INTEGER PRIMARY KEY, token TEXT);"
        "CREATE TABLE IF NOT EXISTS sessions (account_id INTEGER PRIMARY KEY, token TEXT NOT NULL,"
        "created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);"
        "CREATE TABLE IF NOT EXISTS currency (account_id INTEGER PRIMARY KEY, currency_json TEXT NOT NULL DEFAULT '{}',"
        "update_time_json TEXT NOT NULL DEFAULT '{}', academy_location_rank_sum INTEGER NOT NULL DEFAULT 1);"
        "CREATE TABLE IF NOT EXISTS mails (server_id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,"
        "type INTEGER NOT NULL DEFAULT 0, unique_id INTEGER NOT NULL DEFAULT -1, sender TEXT NOT NULL DEFAULT 'Arona',"
        "comment TEXT NOT NULL DEFAULT '', localized_sender_json TEXT, localized_comment_json TEXT,"
        "send_date INTEGER NOT NULL DEFAULT 0, receipt_date INTEGER NOT NULL DEFAULT 0, expire_date INTEGER NOT NULL DEFAULT 0,"
        "order_id INTEGER, product_id INTEGER, is_cash INTEGER NOT NULL DEFAULT 0, is_semi INTEGER NOT NULL DEFAULT 0,"
        "parcel_infos_json TEXT NOT NULL DEFAULT '[]');"
        "CREATE INDEX IF NOT EXISTS idx_mails_account ON mails(account_id);"
        "CREATE TABLE IF NOT EXISTS items (server_id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,"
        "unique_id INTEGER NOT NULL, stack_count INTEGER NOT NULL DEFAULT 0);"
        "CREATE INDEX IF NOT EXISTS idx_items_account ON items(account_id, unique_id);"
        "CREATE TABLE IF NOT EXISTS equipment (server_id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,"
        "unique_id INTEGER NOT NULL, stack_count INTEGER NOT NULL DEFAULT 0, level INTEGER NOT NULL DEFAULT 0,"
        "exp INTEGER NOT NULL DEFAULT 0, tier INTEGER NOT NULL DEFAULT 0, bound_character_server_id INTEGER NOT NULL DEFAULT 0);"
        "CREATE INDEX IF NOT EXISTS idx_equipment_account ON equipment(account_id, unique_id);"
        "CREATE TABLE IF NOT EXISTS characters (server_id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,"
        "unique_id INTEGER NOT NULL, star_grade INTEGER NOT NULL DEFAULT 1, level INTEGER NOT NULL DEFAULT 1,"
        "exp INTEGER NOT NULL DEFAULT 0, favor_rank INTEGER NOT NULL DEFAULT 1, favor_exp INTEGER NOT NULL DEFAULT 0,"
        "public_skill_level INTEGER NOT NULL DEFAULT 1, ex_skill_level INTEGER NOT NULL DEFAULT 1,"
        "passive_skill_level INTEGER NOT NULL DEFAULT 1, extra_passive_skill_level INTEGER NOT NULL DEFAULT 1,"
        "leader_skill_level INTEGER NOT NULL DEFAULT 1, is_favorite INTEGER NOT NULL DEFAULT 0,"
        "equipment_server_ids_json TEXT NOT NULL DEFAULT '[0,0,0]');"
        "CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account_id, unique_id);"
        "CREATE TABLE IF NOT EXISTS memory_lobbies (account_id INTEGER NOT NULL, unique_id INTEGER NOT NULL,"
        "PRIMARY KEY (account_id, unique_id));"
        "CREATE TABLE IF NOT EXISTS echelons (account_id INTEGER NOT NULL, echelon_type INTEGER NOT NULL,"
        "echelon_number INTEGER NOT NULL, extension_type INTEGER NOT NULL DEFAULT 0, json TEXT NOT NULL,"
        "PRIMARY KEY (account_id, echelon_type, echelon_number));");
}

void Storage::beginTransaction() {
    mutex_.lock();
    execLocked("BEGIN IMMEDIATE;");
}
void Storage::commitTransaction() {
    execLocked("COMMIT;");
    mutex_.unlock();
}
void Storage::rollbackTransaction() {
    execLocked("ROLLBACK;");
    mutex_.unlock();
}

std::optional<AccountRow> Storage::accountById(int64_t id) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, std::string("SELECT ") + kAccountColumns + " FROM accounts WHERE server_id=?1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, id);
    if (!s.step()) return std::nullopt;
    return readAccount(s);
}

std::optional<AccountRow> Storage::accountByPublisher(int64_t publisherId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, std::string("SELECT ") + kAccountColumns + " FROM accounts WHERE publisher_account_id=?1 ORDER BY server_id LIMIT 1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, publisherId);
    if (!s.step()) return std::nullopt;
    return readAccount(s);
}

std::vector<AccountRow> Storage::listAccounts() {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<AccountRow> out;
    if (!db_) return out;
    Stmt s(db_, std::string("SELECT ") + kAccountColumns + " FROM accounts ORDER BY server_id");
    if (!s.ok()) return out;
    while (s.step()) out.push_back(readAccount(s));
    return out;
}

int64_t Storage::createAccount(int64_t publisherId, int64_t now) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return 0;
    AccountRow a;
    a.publisherAccountId = publisherId;
    a.state = 1;
    a.level = 1;
    a.lastConnectTime = now;
    a.createDate = now;
    a.retentionDays = 0;
    Stmt s(db_,
           "INSERT INTO accounts (publisher_account_id, state, level, exp, retention_days, last_connect_time, create_date, "
           "call_name_update_time, birth_day, new_mail_pending, forced_flags, birthday_mail_year) "
           "VALUES (?1, 1, 1, 0, 0, ?2, ?2, 0, 0, 0, 0, 0)");
    if (!s.ok()) return 0;
    s.bindInt(1, publisherId);
    s.bindInt(2, now);
    if (!s.done()) return 0;
    return lastInsertId(db_);
}

void Storage::saveAccount(const AccountRow& a) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_,
           "UPDATE accounts SET nickname=?1, call_name=?2, call_name_katakana=?3, call_name_korean=?4, dev_id=?5,"
           "state=?6, level=?7, exp=?8, comment=?9, lobby_mode=?10, represent_character_server_id=?11,"
           "memory_lobby_unique_id=?12, last_connect_time=?13, birth_day=?14, call_name_update_time=?15,"
           "retention_days=?16, vip_level=?17, create_date=?18, unread_mail_count=?19, link_reward_date=?20,"
           "last_returning_date=?21, option_json=?22, tutorial_json=?23, new_mail_pending=?24, forced_flags=?25,"
           "birthday_mail_year=?26, level_reward_claimed_json=?27 WHERE server_id=?28");
    if (!s.ok()) return;
    bindAccountFields(s, a, 1);
    s.bindInt(28, a.serverId);
    s.done();
}

void Storage::resetAccount(int64_t accountId, int64_t now) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    const char* tables[] = {"mails", "items", "equipment", "characters", "memory_lobbies", "echelons", "currency"};
    for (const char* t : tables) {
        Stmt d(db_, std::string("DELETE FROM ") + t + " WHERE account_id=?1");
        if (d.ok()) { d.bindInt(1, accountId); d.done(); }
    }
    Stmt s(db_,
           "UPDATE accounts SET nickname=NULL, call_name=NULL, call_name_katakana=NULL, call_name_korean=NULL,"
           "comment=NULL, state=1, level=1, exp=0, lobby_mode=0, represent_character_server_id=0,"
           "memory_lobby_unique_id=0, birth_day=0, call_name_update_time=0, retention_days=0, vip_level=NULL,"
           "option_json=NULL, tutorial_json=NULL, new_mail_pending=0, forced_flags=0, birthday_mail_year=0,"
           "level_reward_claimed_json=NULL, last_returning_date=NULL, last_connect_time=?2, create_date=?2 "
           "WHERE server_id=?1");
    if (s.ok()) { s.bindInt(1, accountId); s.bindInt(2, now); s.done(); }
}

void Storage::setPublisherToken(int64_t publisherId, const std::string& token) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "INSERT INTO publisher_accounts(publisher_account_id, token) VALUES(?1, ?2) "
                "ON CONFLICT(publisher_account_id) DO UPDATE SET token=excluded.token");
    if (!s.ok()) return;
    s.bindInt(1, publisherId);
    s.bindText(2, token);
    s.done();
}

void Storage::upsertSession(int64_t accountId, const std::string& token, int64_t now) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "INSERT INTO sessions(account_id, token, created_at, updated_at) VALUES(?1, ?2, ?3, ?3) "
                "ON CONFLICT(account_id) DO UPDATE SET token=excluded.token, updated_at=excluded.updated_at");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindText(2, token);
    s.bindInt(3, now);
    s.done();
}

void Storage::deleteSession(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "DELETE FROM sessions WHERE account_id=?1");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.done();
}

std::optional<std::string> Storage::sessionToken(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, "SELECT token FROM sessions WHERE account_id=?1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, accountId);
    if (!s.step()) return std::nullopt;
    return s.colText(0);
}

std::optional<int64_t> Storage::authenticateSession(int64_t accountId, const std::string& token, int64_t now) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || token.empty()) return std::nullopt;
    Stmt s(db_, "SELECT token FROM sessions WHERE account_id=?1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, accountId);
    if (!s.step()) return std::nullopt;
    if (!iequals(s.colText(0), token)) return std::nullopt;
    Stmt u(db_, "UPDATE sessions SET updated_at=?2 WHERE account_id=?1");
    if (u.ok()) { u.bindInt(1, accountId); u.bindInt(2, now); u.done(); }
    return accountId;
}

CurrencyRow Storage::getCurrency(int64_t accountId, int64_t now) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    CurrencyRow out;
    if (!db_) return out;
    Stmt s(db_, "SELECT currency_json, update_time_json, academy_location_rank_sum FROM currency WHERE account_id=?1");
    if (!s.ok()) return out;
    s.bindInt(1, accountId);
    if (!s.step()) {
        // default row materialised lazily by saveCurrency if needed
        return out;
    }
    auto parseMap = [](const std::string& text, std::map<int64_t, int64_t>& target) {
        try {
            json j = json::parse(text);
            if (j.is_object()) {
                for (auto it = j.begin(); it != j.end(); ++it) {
                    try { target[std::stoll(it.key())] = it.value().get<int64_t>(); } catch (...) {}
                }
            }
        } catch (...) {}
    };
    parseMap(s.colText(0), out.currency);
    parseMap(s.colText(1), out.updateTime);
    out.academyLocationRankSum = s.colInt(2);
    return out;
}

void Storage::saveCurrency(int64_t accountId, const CurrencyRow& c) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    auto dumpMap = [](const std::map<int64_t, int64_t>& m) {
        json j = json::object();
        for (const auto& kv : m) j[std::to_string(kv.first)] = kv.second;
        return j.dump();
    };
    Stmt s(db_, "INSERT INTO currency(account_id, currency_json, update_time_json, academy_location_rank_sum) VALUES(?1, ?2, ?3, ?4) "
                "ON CONFLICT(account_id) DO UPDATE SET currency_json=excluded.currency_json, update_time_json=excluded.update_time_json, "
                "academy_location_rank_sum=excluded.academy_location_rank_sum");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindText(2, dumpMap(c.currency));
    s.bindText(3, dumpMap(c.updateTime));
    s.bindInt(4, c.academyLocationRankSum);
    s.done();
}

std::vector<MailRow> Storage::listMails(int64_t accountId, bool includeSemi) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<MailRow> out;
    if (!db_) return out;
    std::string sql = std::string("SELECT ") + kMailColumns + " FROM mails WHERE account_id=?1";
    if (!includeSemi) sql += " AND is_semi=0";
    sql += " ORDER BY server_id";
    Stmt s(db_, sql);
    if (!s.ok()) return out;
    s.bindInt(1, accountId);
    while (s.step()) out.push_back(readMail(s));
    return out;
}

std::optional<MailRow> Storage::getMail(int64_t accountId, int64_t serverId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, std::string("SELECT ") + kMailColumns + " FROM mails WHERE account_id=?1 AND server_id=?2");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, accountId);
    s.bindInt(2, serverId);
    if (!s.step()) return std::nullopt;
    return readMail(s);
}

int64_t Storage::insertMail(MailRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return 0;
    Stmt s(db_, "INSERT INTO mails(account_id, type, unique_id, sender, comment, localized_sender_json, localized_comment_json, "
                "send_date, receipt_date, expire_date, order_id, product_id, is_cash, is_semi, parcel_infos_json) "
                "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)");
    if (!s.ok()) return 0;
    s.bindInt(1, row.accountId);
    s.bindInt(2, row.type);
    s.bindInt(3, row.uniqueId);
    s.bindText(4, row.sender);
    s.bindText(5, row.comment);
    s.bindOptText(6, row.localizedSenderJson);
    s.bindOptText(7, row.localizedCommentJson);
    s.bindInt(8, row.sendDate);
    s.bindInt(9, row.receiptDate);
    s.bindInt(10, row.expireDate);
    s.bindOptInt(11, row.orderId);
    s.bindOptInt(12, row.productId);
    s.bindInt(13, row.isCash ? 1 : 0);
    s.bindInt(14, row.isSemi ? 1 : 0);
    s.bindText(15, row.parcelInfosJson);
    if (!s.done()) return 0;
    row.serverId = lastInsertId(db_);
    return row.serverId;
}

void Storage::updateMail(const MailRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "UPDATE mails SET type=?1, unique_id=?2, sender=?3, comment=?4, localized_sender_json=?5, "
                "localized_comment_json=?6, send_date=?7, receipt_date=?8, expire_date=?9, order_id=?10, "
                "product_id=?11, is_cash=?12, is_semi=?13, parcel_infos_json=?14 WHERE account_id=?15 AND server_id=?16");
    if (!s.ok()) return;
    s.bindInt(1, row.type);
    s.bindInt(2, row.uniqueId);
    s.bindText(3, row.sender);
    s.bindText(4, row.comment);
    s.bindOptText(5, row.localizedSenderJson);
    s.bindOptText(6, row.localizedCommentJson);
    s.bindInt(7, row.sendDate);
    s.bindInt(8, row.receiptDate);
    s.bindInt(9, row.expireDate);
    s.bindOptInt(10, row.orderId);
    s.bindOptInt(11, row.productId);
    s.bindInt(12, row.isCash ? 1 : 0);
    s.bindInt(13, row.isSemi ? 1 : 0);
    s.bindText(14, row.parcelInfosJson);
    s.bindInt(15, row.accountId);
    s.bindInt(16, row.serverId);
    s.done();
}

void Storage::deleteMail(int64_t accountId, int64_t serverId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "DELETE FROM mails WHERE account_id=?1 AND server_id=?2");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindInt(2, serverId);
    s.done();
}

int64_t Storage::countValidUnread(int64_t accountId, int64_t now, bool semi) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return 0;
    Stmt s(db_, "SELECT COUNT(*) FROM mails WHERE account_id=?1 AND receipt_date=0 AND (expire_date=0 OR expire_date>?2) AND is_semi=?3");
    if (!s.ok()) return 0;
    s.bindInt(1, accountId);
    s.bindInt(2, now);
    s.bindInt(3, semi ? 1 : 0);
    if (!s.step()) return 0;
    return s.colInt(0);
}

void Storage::setNewMailPending(int64_t accountId, bool pending) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "UPDATE accounts SET new_mail_pending=?2 WHERE server_id=?1");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindInt(2, pending ? 1 : 0);
    s.done();
}

bool Storage::consumeNewMailPending(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return false;
    Stmt q(db_, "SELECT new_mail_pending FROM accounts WHERE server_id=?1");
    if (!q.ok()) return false;
    q.bindInt(1, accountId);
    if (!q.step()) return false;
    bool pending = q.colInt(0) != 0;
    if (!pending) return false;
    Stmt u(db_, "UPDATE accounts SET new_mail_pending=0 WHERE server_id=?1");
    if (u.ok()) { u.bindInt(1, accountId); u.done(); }
    return true;
}

std::vector<ItemRow> Storage::listItems(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<ItemRow> out;
    if (!db_) return out;
    Stmt s(db_, "SELECT server_id, account_id, unique_id, stack_count FROM items WHERE account_id=?1 ORDER BY server_id");
    if (!s.ok()) return out;
    s.bindInt(1, accountId);
    while (s.step()) {
        ItemRow r;
        r.serverId = s.colInt(0);
        r.accountId = s.colInt(1);
        r.uniqueId = s.colInt(2);
        r.stackCount = s.colInt(3);
        out.push_back(r);
    }
    return out;
}

std::optional<ItemRow> Storage::findItem(int64_t accountId, int64_t uniqueId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, "SELECT server_id, account_id, unique_id, stack_count FROM items WHERE account_id=?1 AND unique_id=?2 ORDER BY server_id LIMIT 1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, accountId);
    s.bindInt(2, uniqueId);
    if (!s.step()) return std::nullopt;
    ItemRow r;
    r.serverId = s.colInt(0);
    r.accountId = s.colInt(1);
    r.uniqueId = s.colInt(2);
    r.stackCount = s.colInt(3);
    return r;
}

int64_t Storage::insertItem(ItemRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return 0;
    Stmt s(db_, "INSERT INTO items(account_id, unique_id, stack_count) VALUES(?1, ?2, ?3)");
    if (!s.ok()) return 0;
    s.bindInt(1, row.accountId);
    s.bindInt(2, row.uniqueId);
    s.bindInt(3, row.stackCount);
    if (!s.done()) return 0;
    row.serverId = lastInsertId(db_);
    return row.serverId;
}

void Storage::updateItem(const ItemRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "UPDATE items SET stack_count=?1 WHERE account_id=?2 AND server_id=?3");
    if (!s.ok()) return;
    s.bindInt(1, row.stackCount);
    s.bindInt(2, row.accountId);
    s.bindInt(3, row.serverId);
    s.done();
}

void Storage::deleteItem(int64_t accountId, int64_t serverId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "DELETE FROM items WHERE account_id=?1 AND server_id=?2");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindInt(2, serverId);
    s.done();
}

std::vector<EquipmentRow> Storage::listEquipment(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<EquipmentRow> out;
    if (!db_) return out;
    Stmt s(db_, "SELECT server_id, account_id, unique_id, stack_count, level, exp, tier, bound_character_server_id "
                "FROM equipment WHERE account_id=?1 ORDER BY server_id");
    if (!s.ok()) return out;
    s.bindInt(1, accountId);
    while (s.step()) {
        EquipmentRow r;
        r.serverId = s.colInt(0);
        r.accountId = s.colInt(1);
        r.uniqueId = s.colInt(2);
        r.stackCount = s.colInt(3);
        r.level = s.colInt(4);
        r.exp = s.colInt(5);
        r.tier = s.colInt(6);
        r.boundCharacterServerId = s.colInt(7);
        out.push_back(r);
    }
    return out;
}

std::optional<EquipmentRow> Storage::findEquipment(int64_t accountId, int64_t uniqueId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, "SELECT server_id, account_id, unique_id, stack_count, level, exp, tier, bound_character_server_id "
                "FROM equipment WHERE account_id=?1 AND unique_id=?2 AND bound_character_server_id=0 ORDER BY server_id LIMIT 1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, accountId);
    s.bindInt(2, uniqueId);
    if (!s.step()) return std::nullopt;
    EquipmentRow r;
    r.serverId = s.colInt(0);
    r.accountId = s.colInt(1);
    r.uniqueId = s.colInt(2);
    r.stackCount = s.colInt(3);
    r.level = s.colInt(4);
    r.exp = s.colInt(5);
    r.tier = s.colInt(6);
    r.boundCharacterServerId = s.colInt(7);
    return r;
}

int64_t Storage::insertEquipment(EquipmentRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return 0;
    Stmt s(db_, "INSERT INTO equipment(account_id, unique_id, stack_count, level, exp, tier, bound_character_server_id) "
                "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)");
    if (!s.ok()) return 0;
    s.bindInt(1, row.accountId);
    s.bindInt(2, row.uniqueId);
    s.bindInt(3, row.stackCount);
    s.bindInt(4, row.level);
    s.bindInt(5, row.exp);
    s.bindInt(6, row.tier);
    s.bindInt(7, row.boundCharacterServerId);
    if (!s.done()) return 0;
    row.serverId = lastInsertId(db_);
    return row.serverId;
}

void Storage::updateEquipment(const EquipmentRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "UPDATE equipment SET stack_count=?1, level=?2, exp=?3, tier=?4, bound_character_server_id=?5 "
                "WHERE account_id=?6 AND server_id=?7");
    if (!s.ok()) return;
    s.bindInt(1, row.stackCount);
    s.bindInt(2, row.level);
    s.bindInt(3, row.exp);
    s.bindInt(4, row.tier);
    s.bindInt(5, row.boundCharacterServerId);
    s.bindInt(6, row.accountId);
    s.bindInt(7, row.serverId);
    s.done();
}

void Storage::deleteEquipment(int64_t accountId, int64_t serverId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "DELETE FROM equipment WHERE account_id=?1 AND server_id=?2");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindInt(2, serverId);
    s.done();
}

std::vector<CharacterRow> Storage::listCharacters(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<CharacterRow> out;
    if (!db_) return out;
    Stmt s(db_, "SELECT server_id, account_id, unique_id, star_grade, level, exp, favor_rank, favor_exp, "
                "public_skill_level, ex_skill_level, passive_skill_level, extra_passive_skill_level, leader_skill_level, "
                "is_favorite, equipment_server_ids_json FROM characters WHERE account_id=?1 ORDER BY server_id");
    if (!s.ok()) return out;
    s.bindInt(1, accountId);
    while (s.step()) {
        CharacterRow r;
        r.serverId = s.colInt(0);
        r.accountId = s.colInt(1);
        r.uniqueId = s.colInt(2);
        r.starGrade = s.colInt(3);
        r.level = s.colInt(4);
        r.exp = s.colInt(5);
        r.favorRank = s.colInt(6);
        r.favorExp = s.colInt(7);
        r.publicSkillLevel = s.colInt(8);
        r.exSkillLevel = s.colInt(9);
        r.passiveSkillLevel = s.colInt(10);
        r.extraPassiveSkillLevel = s.colInt(11);
        r.leaderSkillLevel = s.colInt(12);
        r.isFavorite = s.colInt(13) != 0;
        r.equipmentServerIdsJson = s.colText(14);
        out.push_back(r);
    }
    return out;
}

std::optional<CharacterRow> Storage::findCharacterByUnique(int64_t accountId, int64_t uniqueId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, "SELECT server_id, account_id, unique_id, star_grade, level, exp, favor_rank, favor_exp, "
                "public_skill_level, ex_skill_level, passive_skill_level, extra_passive_skill_level, leader_skill_level, "
                "is_favorite, equipment_server_ids_json FROM characters WHERE account_id=?1 AND unique_id=?2 LIMIT 1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, accountId);
    s.bindInt(2, uniqueId);
    if (!s.step()) return std::nullopt;
    CharacterRow r;
    r.serverId = s.colInt(0);
    r.accountId = s.colInt(1);
    r.uniqueId = s.colInt(2);
    r.starGrade = s.colInt(3);
    r.level = s.colInt(4);
    r.exp = s.colInt(5);
    r.favorRank = s.colInt(6);
    r.favorExp = s.colInt(7);
    r.publicSkillLevel = s.colInt(8);
    r.exSkillLevel = s.colInt(9);
    r.passiveSkillLevel = s.colInt(10);
    r.extraPassiveSkillLevel = s.colInt(11);
    r.leaderSkillLevel = s.colInt(12);
    r.isFavorite = s.colInt(13) != 0;
    r.equipmentServerIdsJson = s.colText(14);
    return r;
}

std::optional<CharacterRow> Storage::findCharacterByServerId(int64_t accountId, int64_t serverId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return std::nullopt;
    Stmt s(db_, "SELECT server_id, account_id, unique_id, star_grade, level, exp, favor_rank, favor_exp, "
                "public_skill_level, ex_skill_level, passive_skill_level, extra_passive_skill_level, leader_skill_level, "
                "is_favorite, equipment_server_ids_json FROM characters WHERE account_id=?1 AND server_id=?2 LIMIT 1");
    if (!s.ok()) return std::nullopt;
    s.bindInt(1, accountId);
    s.bindInt(2, serverId);
    if (!s.step()) return std::nullopt;
    CharacterRow r;
    r.serverId = s.colInt(0);
    r.accountId = s.colInt(1);
    r.uniqueId = s.colInt(2);
    r.starGrade = s.colInt(3);
    r.level = s.colInt(4);
    r.exp = s.colInt(5);
    r.favorRank = s.colInt(6);
    r.favorExp = s.colInt(7);
    r.publicSkillLevel = s.colInt(8);
    r.exSkillLevel = s.colInt(9);
    r.passiveSkillLevel = s.colInt(10);
    r.extraPassiveSkillLevel = s.colInt(11);
    r.leaderSkillLevel = s.colInt(12);
    r.isFavorite = s.colInt(13) != 0;
    r.equipmentServerIdsJson = s.colText(14);
    return r;
}

int64_t Storage::insertCharacter(CharacterRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return 0;
    Stmt s(db_, "INSERT INTO characters(account_id, unique_id, star_grade, level, exp, favor_rank, favor_exp, "
                "public_skill_level, ex_skill_level, passive_skill_level, extra_passive_skill_level, leader_skill_level, "
                "is_favorite, equipment_server_ids_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)");
    if (!s.ok()) return 0;
    s.bindInt(1, row.accountId);
    s.bindInt(2, row.uniqueId);
    s.bindInt(3, row.starGrade);
    s.bindInt(4, row.level);
    s.bindInt(5, row.exp);
    s.bindInt(6, row.favorRank);
    s.bindInt(7, row.favorExp);
    s.bindInt(8, row.publicSkillLevel);
    s.bindInt(9, row.exSkillLevel);
    s.bindInt(10, row.passiveSkillLevel);
    s.bindInt(11, row.extraPassiveSkillLevel);
    s.bindInt(12, row.leaderSkillLevel);
    s.bindInt(13, row.isFavorite ? 1 : 0);
    s.bindText(14, row.equipmentServerIdsJson);
    if (!s.done()) return 0;
    row.serverId = lastInsertId(db_);
    return row.serverId;
}

void Storage::updateCharacter(const CharacterRow& row) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "UPDATE characters SET unique_id=?1, star_grade=?2, level=?3, exp=?4, favor_rank=?5, favor_exp=?6, "
                "public_skill_level=?7, ex_skill_level=?8, passive_skill_level=?9, extra_passive_skill_level=?10, "
                "leader_skill_level=?11, is_favorite=?12, equipment_server_ids_json=?13 "
                "WHERE account_id=?14 AND server_id=?15");
    if (!s.ok()) return;
    s.bindInt(1, row.uniqueId);
    s.bindInt(2, row.starGrade);
    s.bindInt(3, row.level);
    s.bindInt(4, row.exp);
    s.bindInt(5, row.favorRank);
    s.bindInt(6, row.favorExp);
    s.bindInt(7, row.publicSkillLevel);
    s.bindInt(8, row.exSkillLevel);
    s.bindInt(9, row.passiveSkillLevel);
    s.bindInt(10, row.extraPassiveSkillLevel);
    s.bindInt(11, row.leaderSkillLevel);
    s.bindInt(12, row.isFavorite ? 1 : 0);
    s.bindText(13, row.equipmentServerIdsJson);
    s.bindInt(14, row.accountId);
    s.bindInt(15, row.serverId);
    s.done();
}

std::vector<int64_t> Storage::listMemoryLobbies(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<int64_t> out;
    if (!db_) return out;
    Stmt s(db_, "SELECT unique_id FROM memory_lobbies WHERE account_id=?1 ORDER BY unique_id");
    if (!s.ok()) return out;
    s.bindInt(1, accountId);
    while (s.step()) out.push_back(s.colInt(0));
    return out;
}

bool Storage::hasMemoryLobby(int64_t accountId, int64_t uniqueId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return false;
    Stmt s(db_, "SELECT 1 FROM memory_lobbies WHERE account_id=?1 AND unique_id=?2");
    if (!s.ok()) return false;
    s.bindInt(1, accountId);
    s.bindInt(2, uniqueId);
    return s.step();
}

void Storage::insertMemoryLobby(int64_t accountId, int64_t uniqueId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "INSERT OR IGNORE INTO memory_lobbies(account_id, unique_id) VALUES(?1, ?2)");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindInt(2, uniqueId);
    s.done();
}

std::vector<EchelonRecord> Storage::listEchelons(int64_t accountId) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<EchelonRecord> out;
    if (!db_) return out;
    Stmt s(db_, "SELECT echelon_type, echelon_number, extension_type, json FROM echelons WHERE account_id=?1 ORDER BY echelon_type, echelon_number");
    if (!s.ok()) return out;
    s.bindInt(1, accountId);
    while (s.step()) {
        EchelonRecord r;
        r.echelonType = s.colInt(0);
        r.echelonNumber = s.colInt(1);
        r.extensionType = s.colInt(2);
        r.json = s.colText(3);
        out.push_back(r);
    }
    return out;
}

void Storage::saveEchelon(int64_t accountId, const EchelonRecord& rec) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) return;
    Stmt s(db_, "INSERT INTO echelons(account_id, echelon_type, echelon_number, extension_type, json) VALUES(?1,?2,?3,?4,?5) "
                "ON CONFLICT(account_id, echelon_type, echelon_number) DO UPDATE SET extension_type=excluded.extension_type, json=excluded.json");
    if (!s.ok()) return;
    s.bindInt(1, accountId);
    s.bindInt(2, rec.echelonType);
    s.bindInt(3, rec.echelonNumber);
    s.bindInt(4, rec.extensionType);
    s.bindText(5, rec.json);
    s.done();
}

} // namespace millennium
