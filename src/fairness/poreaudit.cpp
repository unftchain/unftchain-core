// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <algorithm> // For std::sort and std::transform.
#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <fairness/node_pofstate.h>
#include <fairness/pof.h>
#include <fairness/poreaudit.h>
#include <fairness/presence.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <logging.h>
#include <map>
#include <mutex>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <random.h>
#include <script/script.h>
#include <streams.h>
#include <string>
#include <sync.h>
#include <uint256.h>
#include <utility> // For std::pair.
#include <validation.h>
#include <vector>

// Global tracking state.
std::map<uint256, int> mapPresenceViolations;
extern std::recursive_mutex cs_presence;
extern std::map<uint256, PresencePing> mapPresence;
extern std::map<uint256, int> fairnessDB;

// =======================================================
// 1. Presence, the basis for reputation.
// =======================================================
bool PoReAudit_CheckPresence(const uint256& nodeFingerPrint)
{
    std::scoped_lock lock(cs_presence);
    auto it = mapPresenceViolations.find(nodeFingerPrint);
    if (it != mapPresenceViolations.end() && it->second > 0) {
        LogPrintf("PoRe[AUDIT]: node %s has %d presence violations — applying penalty\n",
                  nodeFingerPrint.ToString(), it->second);
        return false; // Penalize spam or inconsistencies.
    }

    return true;
}


std::vector<uint256> SelectPoReCommittee(const Consensus::Params& params,
                                         const uint256& seed)
{
    // 1. Build the pool of active PoRe nodes.
    std::vector<uint256> selection_pool;
    {
        std::scoped_lock lock(cs_presence);
        for (const auto& [fp, ping] : mapPresence) {
            if (ping.isPore) selection_pool.push_back(fp);
        }
    }

    // 2️⃣ Expandir si faltan miembros
    if ((int)selection_pool.size() < params.nPoReCommittee) {
        LogPrintf("PoRe[Assemble]: Committee too small (%d/%d), using all nodes.\n",
                  (int)selection_pool.size(), params.nPoReCommittee);

        std::scoped_lock lock(cs_presence);
        selection_pool.clear();
        for (const auto& [fp, _] : mapPresence)
            selection_pool.push_back(fp);
    }

    if (selection_pool.empty()) {
        LogPrintf("PoRe[Assemble]: ⚠️ No active nodes available for the committee.\n");
        return {};
    }

    // 3️⃣ Calcular score determinista
    std::vector<std::pair<uint64_t, uint256>> scored_nodes;
    for (const auto& fp : selection_pool) {
        HashWriter hw;
        hw << seed << fp;
        uint64_t score = UintToArith256(hw.GetHash()).GetLow64();
        scored_nodes.emplace_back(score, fp);
    }

    // 4. Sort by score.
    std::sort(scored_nodes.begin(), scored_nodes.end());

    // 5. Select the first N entries.
    int target_size = std::max(0, params.nPoReCommittee);
    std::vector<uint256> committee;
    committee.reserve(target_size);
    for (size_t i = 0; i < scored_nodes.size() && i < static_cast<size_t>(target_size); ++i) {
        committee.push_back(scored_nodes[i].second);
    }

    // 6️⃣ Log
    LogPrintf("PoRe[Assemble]: 🎯 Committee assembled (%d members, seed=%s)\n",
              (int)committee.size(), seed.ToString().substr(0, 8));
    return committee;
}

static std::vector<PresencePing> GetPingsSinceHeight(const uint256& fp, uint32_t startHeight, uint32_t endHeight)
{
    std::scoped_lock lock(cs_presence);
    std::vector<PresencePing> out;
    auto it = g_presenceHistory.find(fp);
    if (it == g_presenceHistory.end()) return out;

    for (const auto& p : it->second) {
        if (p.blockHeight >= startHeight && p.blockHeight <= endHeight) {
            out.push_back(p);
        }
    }
    // Sort by ascending height to make debugging easier.
    std::sort(out.begin(), out.end(), [](const PresencePing& a, const PresencePing& b) {
        return a.blockHeight < b.blockHeight;
    });
    return out;
}


bool RunPoReCommitteeAudit(const uint256& minerFp,
                           const Consensus::Params& params,
                           int lastIAANHeight,
                           int currentHeight,
                           bool& redirectToFairness)
{
    redirectToFairness = false;
    const int auditEnd = std::max(lastIAANHeight, currentHeight - 1);
    const int window = std::max(0, params.nPoReAuditWindow);
    int auditStart = lastIAANHeight - window;
    if (auditStart < 0) auditStart = 0;

    auto hist = GetPingsSinceHeight(minerFp, auditStart, auditEnd);
    if (hist.empty()) {
        LogPrintf("[PoRe][Audit] Miner %s appeared suddenly without pings from IAAN(h=%d) through h=%d\n",
                  minerFp.ToString().substr(0, 8), auditStart, auditEnd);
        redirectToFairness = true;
        return false;
    }

    for (const auto& p : hist) {
        if (p.pof_counter != 0) {
            LogPrintf("[PoRe][Audit] Miner %s has counter=1 at h=%u after IAAN(h=%d): FRAUD\n",
                      minerFp.ToString().substr(0, 8), p.blockHeight, lastIAANHeight);
            redirectToFairness = true;
            return false;
        }
    }

    LogPrintf("[PoRe][Audit] Miner %s verified: %zu pings after IAAN\n",
              minerFp.ToString().substr(0, 8), hist.size());
    return true;
}


void NodePoFStateDB::StoreCommittee(int height, const std::vector<uint256>& committee, const uint256& hash)
{
    LogPrintf("PoRe[DB]: Committee stored (height=%d, members=%d, hash=%s)\n",
              height, (int)committee.size(), hash.ToString());
    // (opcionalmente: persistirlo en DB local si lo necesitas)
}
