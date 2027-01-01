#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <string>

#include "config.hpp"
#include "protocol.hpp"
#include "storage.hpp"
#include "util.hpp"

namespace millennium {

class SessionCryptoService;

struct HandlerResult {
    bool ok = true;
    int errorCode = 0;
    ojson response; // complete inner response packet when ok
};

class Dispatcher {
public:
    Dispatcher(Storage& storage, const Config& config, SessionCryptoService& crypto);

    // Handles a decoded request: session validation, per-account locking, handler dispatch,
    // notification baseline and base packet fields.
    HandlerResult handle(int protocolId, const json& request, bool glAlias);

private:
    std::shared_ptr<std::timed_mutex> accountMutex(int64_t accountId);

    Storage& storage_;
    const Config& config_;
    SessionCryptoService& crypto_;

    std::mutex poolMutex_;
    std::map<int64_t, std::shared_ptr<std::timed_mutex>> accountMutexes_;

    std::mutex pendingMutex_;
    std::map<int64_t, int64_t> pendingAnswers_;
};

} // namespace millennium
