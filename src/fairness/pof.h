// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef UNFT_FAIRNESS_POF_H
#define UNFT_FAIRNESS_POF_H

#include <consensus/params.h>
#include <cstdint>
#include <dbwrapper.h>
#include <key.h>
#include <map>
#include <net.h>
#include <primitives/block.h>
#include <script/script.h>
#include <string>
#include <sync.h>
#include <uint256.h>
#include <unordered_map>
#include <kernel/cs_main.h>

// ============================
// Forward declarations
// ============================
class CBlockHeader;
class CBlockIndex;
class ChainstateManager;
class CChain;
struct LocalNodeState;
struct PoFNodeState;

namespace node {
struct NodeContext;
class BlockManager;
}
using node::NodeContext;
using node::BlockManager;

namespace Consensus {
struct Params;
}

extern std::unique_ptr<CDBWrapper> g_pofdb;
extern NodeContext* g_node;
extern RecursiveMutex cs_pofdb;


// ============================
// API principal PoF
// ============================
void GenerateProofOfFairness(const CBlockHeader& block,
                             const Consensus::Params& params);

bool CanMineNow(
    const LocalNodeState& st,
    const Consensus::Params& params,
    const CBlockIndex* pindexPrev,
    const ChainstateManager& chainman)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

void HandleFBOnChain(int currentHeight,
                     ChainstateManager& chainman,
                     NodeContext& node,
                     const Consensus::Params& params);

// ============================
// Tipos de datos base
// ============================
struct PoFBase {
    int counter{0};
    std::string seed;
    uint256 nodeFingerPrint;
    bool fallback{false};
    bool out_of_slot{false};
};

struct PoFResult : public PoFBase {
    std::string salt;
    std::string testimony;
    std::vector<unsigned char> signature;
    std::string dnvmMsg; // "DNVM" / "IAAN"
    CPubKey pubkey;
    uint256 macHash;
    uint256 ipHash;
    uint256 hwidHash;
    std::string localSerial;
};

struct ZKIHsRecord {
    uint256 token;
    CPubKey pubkey;
    uint32_t hs_height{0};
    std::vector<unsigned char> sig;
};

struct ZKIMineProof {
    uint8_t version{3};
    CPubKey pubkey;
    uint32_t hs_height{0}; // legacy deprecated
    uint256 salt; // legacy deprecated
    uint256 consensus_zki_id;
    uint256 session_id;
    uint32_t issued_at_height{0};
    uint32_t expires_at_height{0};
    std::vector<unsigned char> sig;
};

namespace PoF {
const CBlockIndex* GetH2Anchor(const CBlockIndex* pindex);
int64_t GetExpectedBlockTime(const CBlockIndex* pindexH2,
                             int height,
                             const Consensus::Params& params);
bool CheckAutoResetCondition(
    const CBlockIndex& pindexPrev,
    const Consensus::Params& params,
    int lastIAANHeight,
    bool includeCurrent)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

int GetLastIAANHeight(
    const CBlockIndex* pindexPrev,
    const Consensus::Params& params)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

bool ApplyPendingIAANReset(const CBlockIndex& pindexPrev);

// bool IsLocalMiner(const CBlock& block);

}; // namespace PoF


// ============================
// Cadencia determinista
// ============================
struct CadenceSlot {
    int nHeight;
    int64_t slotStart;
    int64_t slotEnd;
    int64_t fallbackTh;
};

struct CadenceState {
    bool time_ok{false};
    bool fallback{false};
    bool out_of_slot{false};
};

// ============================
// Global PoF variables.
// ============================
extern std::map<uint256, int> fairnessDB;
extern std::unordered_map<int, CadenceSlot> g_cadenceTable;
extern ChainstateManager* g_chainman;

// ============================
// Funciones utilitarias
// ============================
CadenceSlot GetCadenceSlot(int nHeight,
                           const Consensus::Params& params,
                           const CChain& active_chain);
CadenceSlot GetCadenceSlot(int nHeight,
                           const Consensus::Params& params,
                           const CBlockIndex* pindexPrev,
                           const CChain& active_chain);

CadenceState GetGlobalCadenceState(int nHeight,
                                   const Consensus::Params& params,
                                   const CBlockIndex* pindexPrev,
                                   int64_t candidateTime);

PoFNodeState GenerateDNVMSeed(const uint256& nodeFingerPrint);
PoFNodeState GenerateIAANSeed(const uint256& nodeFingerPrint);

uint256 ComputeZkiHsToken(const CPubKey& pubkey, uint32_t hs_height, const uint256& salt);
uint256 HashZkiHsSignature(const uint256& token);
uint256 HashZkiMineSignature(const uint256& token, int nHeight, const uint256& consensus_zki_id, uint8_t version);
uint256 HashZkiMiningAttestationSignature(const std::string& chain_id,
                                          const uint256& consensus_zki_id,
                                          const uint256& session_id,
                                          uint32_t issued_at_height,
                                          uint32_t expires_at_height);
CScript BuildZkiHsOpReturn(const ZKIHsRecord& rec);
CScript BuildZkiMineOpReturn(const ZKIMineProof& proof);
bool ExtractZkiHsRecord(const CTransaction& tx, ZKIHsRecord& out);
bool ExtractZkiMineProof(const CBlock& block, ZKIMineProof& out);
bool VerifyZkiHsRecord(const ZKIHsRecord& rec);
bool VerifyZkiMineProof(const ZKIMineProof& proof, const std::string& chain_id, int nHeight);

bool HasTimeOkZkiIdSinceIAAN(const Consensus::Params& params,
                               BlockManager& blockman,
                               const CBlockIndex* pindexPrev,
                               int last_iaan_height,
                               const uint256& consensus_zki_id);

// ======================================
// Initialize the Fairness subsystem (PoF, PoRe, and Presence).
// ======================================
void StartFairnessThreads();
void StopFairnessThreads();


#endif // UNFT_FAIRNESS_POF_H
