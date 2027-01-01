#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "util.hpp"

namespace millennium {

// The client stores the gateway RSA public key inside global-metadata.dat as three
// fixed-size string literals (272/272/255 bytes for a 4096-bit key). To let our own
// gateway decrypt the Account_CheckNexon / Queuing_GetAuthTicket handshake we have to
// splice our public key over those three chunks, keeping the byte lengths identical.
// This module locates the chunks by content and applies/restores them, leaving a
// sidecar state file so a later run can restore the official key.

// Splits a normalized (LF, no trailing newline) 4096-bit public-key PEM into the three
// chunks the client's metadata holds. Returns nullopt when the PEM is not 799 bytes.
std::optional<std::array<std::string, 3>> splitGatewayKeyChunks(const std::string& normalizedPem);

struct GatewayKeyChunk {
    uint64_t offset = 0;
    Bytes original;
};

// Locates the three official key chunks in `data`. Returns nullopt when any chunk is
// absent or ambiguous so callers can fail safe instead of corrupting the file.
std::optional<std::array<GatewayKeyChunk, 3>> locateOfficialGatewayKey(const Bytes& data);

// Patches `data` in place with `ourChunks` and records what was overwritten in
// `backup`. Returns the number of chunks actually written (0..3).
int patchGatewayKey(Bytes& data, const std::array<std::string, 3>& ourChunks,
                    std::array<GatewayKeyChunk, 3>& backup);

// Reverts chunks previously recorded by patchGatewayKey.
void restoreGatewayKey(Bytes& data, const std::array<GatewayKeyChunk, 3>& backup);

// File-level helpers with a sidecar state file (JSON).
bool applyGatewayKeyFile(const std::string& metadataPath, const std::string& ourPublicPem,
                         const std::string& statePath, std::string& err);
bool restoreGatewayKeyFile(const std::string& statePath, std::string& err);

} // namespace millennium
