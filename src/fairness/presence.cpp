// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <fairness/node_pofstate.h>
#include <fairness/presence.h>
#include <hash.h>
#include <logging.h>
#include <condition_variable>
#include <mutex>
#include <pubkey.h> // For CPubKey::VerifyCompact().
#include <serialize.h>
#include <streams.h>
#include <thread>
#include <uint256.h>
#include <util/time.h>
#include <validation.h>
#include <vector>

#include <tinyformat.h>

// ===================================================
// Global state.
// ===================================================
std::recursive_mutex cs_presence; // Reentrant: avoid deadlocks on nested locking.
std::map<uint256, PresencePing> mapPresence;
static std::map<uint256, int> mapPresenceViolations;
static int64_t nPresenceInterval = 0;

extern ChainstateManager* g_chainman; // External declaration.

// ===================================================
// Accessors.
// ===================================================
int64_t GetPresenceInterval() { return nPresenceInterval; }
static std::atomic<bool> g_presenceThreadRunning{false};
static std::atomic<bool> g_presenceStopRequested{false};
static std::mutex g_presenceThreadMutex;
static std::condition_variable g_presenceThreadCv;
static std::thread g_presenceThread;
std::map<uint256, std::vector<PresencePing>> g_presenceHistory;

static bool WaitForPresenceStop(std::chrono::seconds timeout)
{
    std::unique_lock<std::mutex> lock(g_presenceThreadMutex);
    return g_presenceThreadCv.wait_for(lock, timeout, [] {
        return g_presenceStopRequested.load();
    });
}


// ===================================================
// Load parameters.
// ===================================================
void LoadPresenceParams()
{
    const Consensus::Params& consensus = Params().GetConsensus();

    // Fixed value from the consensus parameters.
    if (consensus.nPresenceInterval > 0) {
        nPresenceInterval = consensus.nPresenceInterval;
        LogPrintf("Fairness[Presence]: interval set by consensus → %llds\n", nPresenceInterval);


    } else {
        // Fallback de emergencia
        nPresenceInterval = DEFAULT_PRESENCE_INTERVAL;
        LogPrintf("Fairness[Presence][WARN]: consensus interval undefined, using default → %llds\n",
                  nPresenceInterval);
    }

    // Sanity check: que nunca baje de 60s
    if (nPresenceInterval < 60) {
        LogPrintf("Fairness[Presence][SEC]: adjusted unsafe interval (%llds) → 60s minimum enforced\n",
                  nPresenceInterval);
        nPresenceInterval = 60;
    }
}

// ===================================================
// Registro de infracciones
// ===================================================
void RegisterPresenceViolation(const uint256 nodeFingerPrint, int64_t now, int64_t delta)
{
    mapPresenceViolations[nodeFingerPrint]++;
    int strikes = mapPresenceViolations[nodeFingerPrint];

    std::string fp = nodeFingerPrint.ToString();
    LogPrintf("Fairness[Presence][SEC]: node %s violation #%d (Δ=%llds)\n", fp, strikes, delta);

    if (strikes >= 3) {
        LogPrintf("Fairness[Presence][SEC]: node %s flagged as spammer\n", fp);
        // Possible future penalty: reduce PoRe or Fairness weight.
    }
}

// ===================================================
// Send a presence ping.
// ===================================================
void SendPresencePing(const uint256& nodeFingerPrint, const uint256& lastBlockHash)
{
    auto now_time_point = NodeClock::now();
    int64_t now = std::chrono::duration_cast<std::chrono::seconds>(now_time_point.time_since_epoch()).count();

    std::scoped_lock lock(cs_presence);

    auto it = mapPresence.find(nodeFingerPrint);
    if (it != mapPresence.end()) {
        int64_t delta = now - it->second.timestamp;
        if (delta <= 0) delta = 1;

        if (delta < nPresenceInterval) {
            LogPrintf("Fairness[Presence][SEC]: ⏱️ Early ping from %s (Δ=%llds < %llds)\n",
                      nodeFingerPrint.ToString().substr(0, 8), delta, nPresenceInterval);
            RegisterPresenceViolation(nodeFingerPrint, now, delta);
            return;
        }
    }

    // Compute the ping hash.
    HashWriter hw{};
    hw << nodeFingerPrint << now << lastBlockHash;
    uint256 pingHash = hw.GetHash();

    PresencePing ping;
    ping.nodeFingerPrint = nodeFingerPrint;
    ping.timestamp = now;
    ping.lastBlockHash = lastBlockHash;
    ping.pingHash = pingHash;

    try {
        const LocalNodeState st = NodePoFStateDB::Get().GetLocalState();
        ping.pof_counter = st.counter;
        ping.blockHeight = WITH_LOCK(::cs_main, return g_chainman->ActiveChain().Tip()->nHeight);
    } catch (const std::exception& e) {
        LogPrintf("Fairness[Presence][PoF]: ❌ failed to read PoF state: %s\n", e.what());
        ping.pof_counter = 0;
        ping.blockHeight = 0;
    }

    ping.isPore = gArgs.GetBoolArg("-pore", false) || gArgs.GetBoolArg("-isPore", false);

    // Record the current ping.
    mapPresence[nodeFingerPrint] = ping;

    // Record the ping in the full history.
    g_presenceHistory[nodeFingerPrint].push_back(ping);

    LogPrintf("Fairness[Presence]: %s | ctr=%u | h=%u | pore=%s\n",
              nodeFingerPrint.ToString().substr(0, 8),
              ping.pof_counter,
              ping.blockHeight,
              ping.isPore ? "true" : "false");
}


void ResetPresenceHistoryOnIAAN()
{
    std::scoped_lock lock(cs_presence);
    g_presenceHistory.clear();
    LogPrintf("Fairness[Presence]: Global history reset by IAAN\n");
}


// ===================================================
// Cryptographic verification of the ping.
// ===================================================
bool VerifyPresencePing(const PresencePing& ping, const CPubKey& pubKey)
{
    // Recompute the hash the same way as the sender.
    HashWriter hw{};
    hw << ping.nodeFingerPrint << ping.timestamp << ping.lastBlockHash;
    uint256 msgHash = hw.GetHash();

    // Verify the signature (v29 uses standard Verify()).
    if (!pubKey.Verify(msgHash, ping.signature)) {
        LogPrintf("Fairness[Presence]: ❌ Invalid signature for ping %s\n", ping.nodeFingerPrint);
        return false;
    }

    return true;
}
// ===================================================
// Presence consensus checks.
// ===================================================
bool CheckPresenceConsensus(int64_t now)
{
    std::scoped_lock lock(cs_presence);

    for (const auto& [nodeFingerPrint, ping] : mapPresence) {
        int64_t delta = now - ping.timestamp;
        if (delta > nPresenceInterval) {
            LogPrintf("Fairness[Presence]: node %s OFFLINE (Δ=%llds)\n", nodeFingerPrint.ToString(), delta);
            return false;
        }
    }
    return true;
}

// ===================================================
// 🧵 Hilo de presencia (daemon 6h loop)
// ===================================================
void ThreadPresence()
{
    // Prevent multiple presence threads from running concurrently.
    if (g_presenceThreadRunning.exchange(true)) {
        LogPrintf("Fairness[Presence][WARN]: Presence thread already running — skipping new instance\n");
        return;
    }

    LogPrintf("Fairness[Presence]: thread started (interval=%llds)\n", nPresenceInterval);
    std::ostringstream tid;
    tid << std::this_thread::get_id();
    LogPrintf("Fairness[Presence][DBG]: ThreadPresence started on thread_id=%s\n", tid.str());


    // Delay the first ping after startup.
    if (WaitForPresenceStop(std::chrono::seconds(nPresenceInterval))) {
        g_presenceThreadRunning = false;
        LogPrintf("Fairness[Presence]: thread stop acknowledged before first ping\n");
        return;
    }


    while (!g_presenceStopRequested.load()) {
        try {
            if (!g_chainman) {
                WaitForPresenceStop(std::chrono::seconds(5));
                continue;
            }

            const CBlockIndex* tip = nullptr;
            {
                LOCK(::cs_main);
                tip = g_chainman->ActiveChain().Tip();
            }

            if (tip) {
                const LocalNodeState st = NodePoFStateDB::Get().GetLocalState();
                SendPresencePing(st.nodeFingerPrint, tip->GetBlockHash());
            }

            WaitForPresenceStop(std::chrono::seconds(nPresenceInterval));

        } catch (const std::exception& e) {
            LogPrintf("Fairness[Presence]: thread error %s\n", e.what());
            WaitForPresenceStop(std::chrono::seconds(10));
        }
    }

    g_presenceThreadRunning = false;
    LogPrintf("Fairness[Presence]: thread stopped cleanly\n");
}

void StartPresenceThread()
{
    std::lock_guard<std::mutex> lock(g_presenceThreadMutex);

    if (g_presenceThread.joinable()) {
        LogPrintf("Fairness[Presence][WARN]: background thread already managed\n");
        return;
    }

    g_presenceStopRequested = false;
    g_presenceThread = std::thread(ThreadPresence);
}

void StopPresenceThread()
{
    {
        std::lock_guard<std::mutex> lock(g_presenceThreadMutex);
        if (!g_presenceThread.joinable()) {
            g_presenceStopRequested = false;
            return;
        }
        g_presenceStopRequested = true;
    }

    g_presenceThreadCv.notify_all();
    g_presenceThread.join();

    {
        std::lock_guard<std::mutex> lock(g_presenceThreadMutex);
        g_presenceStopRequested = false;
    }
}


std::string PresencePing::ToString() const
{
    return strprintf(
        "PresencePing(node=%s, time=%lld, lastBlock=%s, hash=%s)",
        nodeFingerPrint,
        timestamp,
        lastBlockHash.ToString(),
        pingHash.ToString());
}
