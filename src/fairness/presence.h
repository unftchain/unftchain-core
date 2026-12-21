// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef UNFT_FAIRNESS_PRESENCE_H
#define UNFT_FAIRNESS_PRESENCE_H

#include <cstdint>
#include <string>
#include <uint256.h>
#include <vector>

// ======================================
// 🔧 Default configuration
// ======================================
static constexpr int64_t DEFAULT_PRESENCE_INTERVAL = 6 * 60 * 60; // 6 horas

// ======================================
// 🔹 Estructura de ping de presencia
// ======================================
struct PresencePing {
    uint256 nodeFingerPrint;
    int64_t timestamp{0};
    uint256 lastBlockHash;
    uint256 pingHash;
    std::vector<unsigned char> signature;
    uint32_t pof_counter = 0;
    uint32_t blockHeight;
    bool isPore = false;
    std::string ToString() const;
};

extern std::map<uint256, std::vector<PresencePing>> g_presenceHistory;


// ======================================
// Public Presence API.
// ======================================
/**
 * Load consensus parameters such as the interval
 * from chainparams or command-line options (-presenceinterval).
 */
void LoadPresenceParams();

/**
 * Send a signed presence ping using nodeId and the latest block hash.
 */
void SendPresencePing(const uint256& nodeFingerPrint, const uint256& lastBlockHash);

/**
 * Verify that all registered nodes are still within the active interval.
 */
bool CheckPresenceConsensus(int64_t now);

/**
 * Worker thread that sends periodic presence pings.
 */
void ThreadPresence();
void StartPresenceThread();
void StopPresenceThread();

/**
 * Return the current ping interval in seconds.
 */
int64_t GetPresenceInterval();


bool VerifyPresencePing(const PresencePing& ping, const CPubKey& pubKey);

void ResetPresenceHistoryOnIAAN();


extern std::recursive_mutex cs_presence;
extern std::map<uint256, PresencePing> mapPresence;


#endif // UNFT_FAIRNESS_PRESENCE_H
