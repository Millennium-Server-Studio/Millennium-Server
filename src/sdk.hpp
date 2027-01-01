#pragma once

#include "config.hpp"

namespace httplib {
class Server;
}

namespace millennium {

// Registers the SDK / platform bootstrap endpoints that the real Steam client
// calls before it ever reaches the game gateway. All of these are original
// implementations serving the same wire shapes the client expects; no code is
// shared with any other project.
void registerSdkRoutes(httplib::Server& srv, const Config& config);

} // namespace millennium
