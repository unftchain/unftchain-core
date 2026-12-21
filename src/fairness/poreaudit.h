// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef UNFT_FAIRNESS_POREAUDIT_H
#define UNFT_FAIRNESS_POREAUDIT_H

#include <consensus/params.h>
#include <chain.h>
#include <logging.h>
#include <map>
#include <mutex>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <string>
#include <uint256.h>
#include <vector>

// ============================================================
// Overview.
// ------------------------------------------------------------
// PoReAudit checks mining behavior after the fact (Post-Fairness).
//
// 1. Check presence integrity to detect spam or simulation.
// 2. Check mining behavior using the Fairness window and TrustScore.
// ============================================================

// ============================================================
// Main functions.
// ============================================================

// Check whether the node passed the presence checks without spamming.
bool PoReAudit_CheckPresence(const uint256& nodeFingerPrint);

struct PoReVote {
    std::string nodeId;
    bool decision;
    std::string reason;
};

std::vector<uint256> GetEligiblePoReNodes();

std::vector<uint256> SelectPoReCommittee(const Consensus::Params& params,
                                         const uint256& seed);

bool RunPoReCommitteeAudit(const uint256& minerFp,
                           const Consensus::Params& params,
                           int lastIAANHeight,
                           int currentHeight,
                           bool& redirectToFairness);

/* @brief Extract the miner fingerprint from a block's coinbase transaction. The first coinbase input's scriptSig must include the 32-byte fingerprint after OP_RETURN. @param pblock Block to inspect. @return The fingerprint if present and valid, or a null uint256 otherwise. */

uint256 ExtractMinerFpFromCoinbase(const CBlock* pblock);

/*

// ============================================================
// Global symbols defined in presence.cpp and pof.cpp.
// ============================================================

// Global map of presence violations.
extern std::map<std::string, int> mapPresenceViolations;

// Mapa global de historial de fairness (bloques minados)
extern std::map<uint256, int> fairnessDB;

// Mutex de presencia compartido
extern std::mutex cs_presence;

// ===================================================
// Seed signature verification for PoRe audits.
// ===================================================
bool VerifySignedSeed(const std::string& baseMsg,
                      const uint256& nodeFingerPrint,
                      const std::array<unsigned char, 32>& salt,
                      const uint256& expectedSeed,
                      const std::vector<unsigned char>& signature,
                      const CPubKey& pubKey)

*/

#endif // UNFT_FAIRNESS_POREAUDIT_H
