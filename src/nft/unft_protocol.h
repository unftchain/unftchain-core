#pragma once

#include <array>
#include <consensus/params.h>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

class CScript;      // forward declaration
class CTransaction; // forward declaration

namespace UNFT {

/// Read the current magic prefix from the consensus parameters.
std::span<const unsigned char> Magic(const Consensus::Params& c);

/// Current UNFTBox protocol version.
uint8_t Version(const Consensus::Params& c);

/// Check whether a buffer begins with the UNFT magic prefix.
bool HasMagicPrefix(const std::vector<unsigned char>& buf, const Consensus::Params& c);

/// Prepend the magic prefix and version to a buffer.
void AppendMagicAndVersion(std::vector<unsigned char>& out, const Consensus::Params& c);

/// Read the version byte immediately after the magic prefix.
uint8_t ExtractVersion(const std::vector<unsigned char>& buf, const Consensus::Params& c);

bool IsUNFTPayload(const std::vector<unsigned char>& data);

bool IsUNFTTransaction(const CTransaction& tx);

} // namespace UNFT
