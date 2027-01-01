#pragma once

#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "config.hpp"
#include "crypto.hpp"
#include "gateway.hpp"
#include "handlers.hpp"
#include "storage.hpp"
namespace httplib {
class Server;
}

namespace millennium {

class App {
public:
    explicit App(Config config);
    ~App();
    App(const App&) = delete;
    App& operator=(const App&) = delete;

    bool init(std::string& err);
    bool start(std::string& err);
    void stop();

    int boundPort() const { return boundPort_; }
    bool running() const { return running_.load(); }
    Config& config() { return config_; }
    Storage& storage() { return storage_; }
    RsaKey& rsaKey() { return rsaKey_; }
    AesSessionStore& aesStore() { return aesStore_; }
    Dispatcher& dispatcher() { return *dispatcher_; }
    Gateway& gateway() { return *gateway_; }

private:
    void registerRoutes();
    std::string buildStatusPage();

    Config config_;
    Storage storage_;
    RsaKey rsaKey_;
    AesSessionStore aesStore_;
    std::unique_ptr<SessionCryptoService> crypto_;
    std::unique_ptr<Dispatcher> dispatcher_;
    std::unique_ptr<Gateway> gateway_;
    std::unique_ptr<httplib::Server> server_;
    std::thread listenThread_;
    int boundPort_ = 0;
    std::atomic<bool> running_{false};
    Bytes logoBytes_;
    bool clientPatched_ = false;
    std::string clientPatchStatePath_;
    bool gamescalePatched_ = false;
    std::string gamescalePatchStatePath_;
};

} // namespace millennium
