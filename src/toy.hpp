#pragma once

#include "config.hpp"

namespace httplib {
class Server;
}

namespace millennium {

// The toy-SDK endpoints the Steam client's native gamescale SDK calls during login.
// enterToy / signInWithTicket / terms answer in plain JSON; the getPolicyList /
// getUserInfo / getTermsList / logoutSVC family and the pre-login getCountry /
// getPromotion probes answer with AES-128-ECB ciphertext the SDK decrypts locally.
void registerToyRoutes(httplib::Server& srv, const Config& config);

} // namespace millennium
