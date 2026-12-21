#pragma once
#include <map>
#include <nft/nft_validator.h>
#include <string>
#include <sync.h>
#include <uint256.h>
#include <univalue.h>

namespace UNFT {

/**
 * In-memory NFT index.
 * Temporarily record each validated NFT.
 * This could be persisted in LevelDB later.
 */

// Store a validated NFT by transaction ID.
void IndexNFT(const uint256& txid, const UNFT::UNFTData& data);

// Retrieve an NFT's metadata by transaction ID.
bool GetNFT(const uint256& txid, UNFT::UNFTData& out);

// Convert NFTData to a JSON object.
UniValue ToJSON(const UNFT::UNFTData& d);

// Return all indexed NFTs as an array.
UniValue ListAll();

} // namespace UNFT
