#pragma once

#include "config.hpp"

namespace httplib {
class Server;
}

namespace millennium {

// The IAS / IMS account-link endpoints the Steam client's native gamescale SDK
// calls after toy sign-in, to exchange a web token for a ticket and then a game
// token. All responses are plain JSON; token state is a single in-memory session.
void registerIasRoutes(httplib::Server& srv, const Config& config);

} // namespace millennium
