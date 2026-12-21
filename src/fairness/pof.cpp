// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "fairness/pof.h"
#include "fairness/node_pofstate.h"
#include <algorithm>
#include <arith_uint256.h>
#include <cassert>
#include <chain.h>
#include <cmath>
#include <consensus/params.h>
#include <fairness/presence.h>
#include <hash.h>
#include <logging.h>
#include <map>
#include <net.h>
#include <net_processing.h>
#include <node/context.h>
#include <pow.h>
#include <pubkey.h>
#include <random.h>
#include <set>
#include <span.h>
#include <sstream>
#include <streams.h>
#include <string>
#include <sync.h>
#include <thread>
#include <tinyformat.h>
#include <uint256.h>
#include <unordered_map>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>
#include <vector>
#include <node/blockstorage.h>


// ===================================================
// 🔐 Globals y FWDDecs
// ===================================================
static Mutex g_pof_cs;
static std::map<uint256, PoFResult> g_pof_cache
    GUARDED_BY(g_pof_cs);

static const std::string ZKI_HS_TAG = "ZKI_HS_V1";
static const std::string ZKI_MINE_TAG_V1 = "ZKI_MINE_V1";
static const std::string ZKI_MINE_TAG_V2 = "ZKI_MINE_V2";
static const std::string ZKI_MINE_TAG_V3 = "ZKI_MINE_V3";

std::map<uint256, int> fairnessDB;
std::unordered_map<int, CadenceSlot> g_cadenceTable;

std::unique_ptr<CDBWrapper> g_pofdb;
RecursiveMutex cs_pofdb;

ChainstateManager* g_chainman = nullptr;

// ===================================================
// Seed and state generation.
// ===================================================

PoFNodeState GenerateDNVMSeed(const uint256& nodeFingerPrint)
{
    std::vector<unsigned char> salt(32);
    GetStrongRandBytes(Span<unsigned char>(salt.data(), salt.size()));

    std::vector<unsigned char> buf;
    buf.insert(buf.end(), salt.begin(), salt.end());
    buf.insert(buf.end(), nodeFingerPrint.begin(), nodeFingerPrint.end());
    buf.insert(buf.end(), (const unsigned char*)"DONOTVISITME",
               (const unsigned char*)"DONOTVISITME" + 12);

    uint256 seedHash = Hash(MakeUCharSpan(buf));

    PoFNodeState state;
    state.seed = seedHash.ToString();
    state.salt = HexStr(salt);
    state.nodeFingerPrint = nodeFingerPrint;
    return state;
}

PoFNodeState GenerateIAANSeed(const uint256& nodeFingerPrint)
{
    std::vector<unsigned char> salt(32);
    GetStrongRandBytes(Span<unsigned char>(salt.data(), salt.size()));

    std::vector<unsigned char> buf;
    buf.insert(buf.end(), salt.begin(), salt.end());
    buf.insert(buf.end(), nodeFingerPrint.begin(), nodeFingerPrint.end());
    buf.insert(buf.end(), (const unsigned char*)"IAMAVAILABLENOW",
               (const unsigned char*)"IAMAVAILABLENOW" + 15);

    uint256 seedHash = Hash(MakeUCharSpan(buf));

    PoFNodeState state;
    state.seed = seedHash.ToString();
    state.salt = HexStr(salt);
    state.nodeFingerPrint = nodeFingerPrint;
    return state;
}

// ===================================================
// Core PoF
// ===================================================
// Miner-side PoF generation logic.
// Retained in the Validator Node as a protocol reference.
// Not invoked during validation of received blocks.
void GenerateProofOfFairness(const CBlockHeader& block,
                             const Consensus::Params& params)
    EXCLUSIVE_LOCKS_REQUIRED(!g_pof_cs)
{
    // Load the current local state.
    LocalNodeState st = NodePoFStateDB::Get().GetLocalState();

    // Generate a unique node fingerprint from the hardware ID and serial number.
    PoFResult res;
    res.hwidHash = LoadHWID();
    res.localSerial = LoadLocalSerial();
    res.nodeFingerPrint = ComputeNodeFingerPrint(res.hwidHash, res.localSerial);
    res.macHash = st.macHash;
    res.ipHash = st.ipHash;


    // ===================================================
    // 1. Generate and record the actual DNVM seed.
    // ===================================================
    PoFNodeState dnvmState = GenerateDNVMSeed(res.nodeFingerPrint);

    // Store it in memory and in the database.
    NodePoFStateDB::Get().SetDNVMSeed(dnvmState.seed);
    NodePoFStateDB::Get().SetSalt(dnvmState.salt);

    g_pofdb->Write("dnvm_seed", dnvmState.seed);
    g_pofdb->Write("dnvm_salt", dnvmState.salt);

    // Registrar mensaje
    res.seed = dnvmState.seed;
    res.salt = dnvmState.salt;
    res.dnvmMsg = "DNVM";


    // ===================================================
    // 2. Sign the seed with an ephemeral signature over the salt and fingerprint hash.
    // ===================================================
    std::vector<unsigned char> salt_bytes = ParseHex(res.salt);
    std::vector<unsigned char> ephemeral_input;
    ephemeral_input.insert(ephemeral_input.end(), salt_bytes.begin(), salt_bytes.end());
    ephemeral_input.insert(ephemeral_input.end(),
                           res.nodeFingerPrint.begin(),
                           res.nodeFingerPrint.end());

    uint256 ephemeralHash = Hash(MakeUCharSpan(ephemeral_input));
    res.signature.assign(ephemeralHash.begin(), ephemeralHash.end());

    // ===================================================
    // 3. Log the DNVM event.
    // ===================================================
    res.testimony = strprintf(
        "PoF[DNVM]: nodeId=%llu | seed=%s | salt=%s | fp=%s",
        st.nodeId, res.seed, res.salt,
        res.nodeFingerPrint.ToString());

    LogPrintf("%s\n", res.testimony);

    // 4. Optionally store it in the global cache.
    const uint256 block_hash = block.GetHash();
    {
        LOCK(g_pof_cs);
        g_pof_cache[block_hash] = std::move(res);
    }

    LogPrintf("PoF[DNVM]: ✅ DNVM seed recorded and stored in the database.\n");
}

std::optional<PoFResult> GetPoFResult(const uint256& block_hash)
    EXCLUSIVE_LOCKS_REQUIRED(!g_pof_cs)
{
    LOCK(g_pof_cs);

    auto it = g_pof_cache.find(block_hash);
    if (it == g_pof_cache.end()) {
        return std::nullopt;
    }

    return it->second;
}

uint256 ComputeZkiHsToken(const CPubKey& pubkey, uint32_t hs_height, const uint256& salt)
{
    HashWriter hw;
    hw << ZKI_HS_TAG;
    hw << pubkey;
    hw << hs_height;
    hw << salt;
    return hw.GetHash();
}

uint256 HashZkiHsSignature(const uint256& token)
{
    HashWriter hw;
    hw << std::string("ZKI_HS_SIG_V1");
    hw << token;
    return hw.GetHash();
}

uint256 HashZkiMineSignature(const uint256& token, int nHeight, const uint256& consensus_zki_id, uint8_t version)
{
    HashWriter hw;
    if (version >= 2) {
        hw << std::string("ZKI_MINE_SIG_V2");
        hw << token;
        hw << nHeight;
        hw << consensus_zki_id;
    } else {
        hw << std::string("ZKI_MINE_SIG_V1");
        hw << token;
        hw << nHeight;
    }
    return hw.GetHash();
}

uint256 HashZkiMiningAttestationSignature(const std::string& chain_id,
                                          const uint256& consensus_zki_id,
                                          const uint256& session_id,
                                          uint32_t issued_at_height,
                                          uint32_t expires_at_height)
{
    const std::string payload = strprintf("UNFT_ZKI_MINING_ATTEST_V1|%s|%s|%s|%u|%u",
                                          chain_id,
                                          consensus_zki_id.ToString(),
                                          session_id.ToString(),
                                          issued_at_height,
                                          expires_at_height);
    uint256 out;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(payload.data()), payload.size())
        .Finalize(out.begin());
    return out;
}

CScript BuildZkiHsOpReturn(const ZKIHsRecord& rec)
{
    DataStream ds;
    ds << ZKI_HS_TAG;
    ds << rec.token;
    ds << rec.pubkey;
    ds << rec.hs_height;
    ds << rec.sig;
    return CScript() << OP_RETURN << std::vector<unsigned char>((unsigned char*)ds.data(), (unsigned char*)ds.data() + ds.size());
}

CScript BuildZkiMineOpReturn(const ZKIMineProof& proof)
{
    DataStream ds;
    const std::string tag = (proof.version >= 3) ? ZKI_MINE_TAG_V3 : ((proof.version >= 2) ? ZKI_MINE_TAG_V2 : ZKI_MINE_TAG_V1);
    ds << tag;
    ds << proof.pubkey;
    if (proof.version >= 3) {
        ds << proof.consensus_zki_id;
        ds << proof.session_id;
        ds << proof.issued_at_height;
        ds << proof.expires_at_height;
    } else {
        ds << proof.hs_height;
        ds << proof.salt;
        ds << proof.consensus_zki_id;
    }
    ds << proof.sig;
    return CScript() << OP_RETURN << std::vector<unsigned char>((unsigned char*)ds.data(), (unsigned char*)ds.data() + ds.size());
}

bool ExtractZkiHsRecord(const CTransaction& tx, ZKIHsRecord& out)
{
    for (const CTxOut& txo : tx.vout) {
        const CScript& spk = txo.scriptPubKey;
        CScript::const_iterator it = spk.begin();
        opcodetype op;
        if (!spk.GetOp(it, op) || op != OP_RETURN) continue;

        std::vector<unsigned char> push;
        if (!spk.GetOp(it, op, push)) continue;
        if (push.empty()) continue;

        try {
            DataStream ds(push);
            std::string tag;
            ds >> tag;
            if (tag != ZKI_HS_TAG) continue;

            ds >> out.token;
            ds >> out.pubkey;
            ds >> out.hs_height;
            ds >> out.sig;
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    return false;
}

bool ExtractZkiMineProof(const CBlock& block, ZKIMineProof& out)
{
    if (block.vtx.empty() || !block.vtx[0]) return false;
    const CTransaction& cb = *block.vtx[0];

    for (const CTxOut& txo : cb.vout) {
        const CScript& spk = txo.scriptPubKey;
        CScript::const_iterator it = spk.begin();
        opcodetype op;
        if (!spk.GetOp(it, op) || op != OP_RETURN) continue;

        std::vector<unsigned char> push;
        if (!spk.GetOp(it, op, push)) continue;
        if (push.empty()) continue;

        try {
            DataStream ds(push);
            std::string tag;
            ds >> tag;
            if (tag == ZKI_MINE_TAG_V3) {
                out.version = 3;
                out.hs_height = 0;
                out.salt = uint256::ZERO;
                ds >> out.pubkey;
                ds >> out.consensus_zki_id;
                ds >> out.session_id;
                ds >> out.issued_at_height;
                ds >> out.expires_at_height;
                ds >> out.sig;
                return true;
            }
            if (tag == ZKI_MINE_TAG_V2) {
                out.version = 2;
                out.session_id = uint256::ZERO;
                out.issued_at_height = 0;
                out.expires_at_height = 0;
                ds >> out.pubkey;
                ds >> out.hs_height;
                ds >> out.salt;
                ds >> out.consensus_zki_id;
                ds >> out.sig;
                return true;
            }
            if (tag != ZKI_MINE_TAG_V1) continue;

            out.version = 1;
            out.consensus_zki_id = uint256::ZERO;
            ds >> out.pubkey;
            ds >> out.hs_height;
            ds >> out.salt;
            ds >> out.sig;
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    return false;
}

bool VerifyZkiHsRecord(const ZKIHsRecord& rec)
{
    if (!rec.pubkey.IsFullyValid()) return false;
    if (rec.sig.empty()) return false;
    const uint256 h = HashZkiHsSignature(rec.token);
    return rec.pubkey.Verify(h, rec.sig);
}

bool VerifyZkiMineProof(const ZKIMineProof& proof, const std::string& chain_id, int nHeight)
{
    if (!proof.pubkey.IsFullyValid()) return false;
    if (proof.sig.empty()) return false;
    if (proof.version >= 3) {
        if (proof.consensus_zki_id.IsNull() || proof.session_id.IsNull()) return false;
        if (proof.issued_at_height == 0 || proof.expires_at_height == 0) return false;
        if (proof.issued_at_height > proof.expires_at_height) return false;
        if (nHeight < static_cast<int>(proof.issued_at_height) || nHeight > static_cast<int>(proof.expires_at_height)) return false;
        const uint256 h = HashZkiMiningAttestationSignature(chain_id,
                                                            proof.consensus_zki_id,
                                                            proof.session_id,
                                                            proof.issued_at_height,
                                                            proof.expires_at_height);
        return proof.pubkey.Verify(h, proof.sig);
    }
    const uint256 token = ComputeZkiHsToken(proof.pubkey, proof.hs_height, proof.salt);
    const uint256 h = HashZkiMineSignature(token, nHeight, proof.consensus_zki_id, proof.version);
    return proof.pubkey.Verify(h, proof.sig);
}

bool HasTimeOkZkiIdSinceIAAN(const Consensus::Params& params,
                               BlockManager& blockman,
                               const CBlockIndex* pindexPrev,
                               int last_iaan_height,
                               const uint256& consensus_zki_id)
{
    if (!pindexPrev || consensus_zki_id.IsNull()) return false;
    // Bootstrap special-case: heights 1 and 2 are both admissible before the
    // cadence history is separated by the first IAAN trigger. Exclude them from
    // the duplicate scan so late-joining nodes don't infer a fake double
    // time_ok from the chain bootstrap itself.
    const int start_height = (last_iaan_height <= 0)
        ? 3
        : std::max(0, last_iaan_height + 1);

    for (const CBlockIndex* cursor = pindexPrev; cursor && cursor->nHeight >= start_height; cursor = cursor->pprev) {
        CBlock prev_block;
        if (!blockman.ReadBlock(prev_block, *cursor)) {
            continue;
        }
        ZKIMineProof prev_proof{};
        if (!ExtractZkiMineProof(prev_block, prev_proof)) {
            continue;
        }
        if (prev_proof.version < 2 || prev_proof.consensus_zki_id != consensus_zki_id) {
            continue;
        }
        const CadenceState cs_prev = GetGlobalCadenceState(cursor->nHeight, params,
                                                           cursor->pprev, prev_block.GetBlockTime());
        if (cs_prev.time_ok) {
            return true;
        }
    }

    return false;
}

// ===================================================
// Deterministic cadence starting at block 2.
// ===================================================

const CBlockIndex* PoF::GetH2Anchor(const CBlockIndex* pindex)
{
    while (pindex && pindex->nHeight > 2) {
        pindex = pindex->pprev;
    }
    return (pindex && pindex->nHeight == 2) ? pindex : nullptr;
}

int64_t PoF::GetExpectedBlockTime(const CBlockIndex* pindexH2,
                                  int height,
                                  const Consensus::Params& params)
{
    assert(pindexH2 && pindexH2->nHeight == 2);
    if (height < 2) return 0;
    return int64_t(pindexH2->nTime) + int64_t(height - 2) * params.nBlockTime;
}

CadenceSlot GetCadenceSlot(int nHeight,
                           const Consensus::Params& params,
                           const CBlockIndex* pindexPrev,
                           const CChain& active_chain)
{
    const CBlockIndex* anchor = nullptr;

    // During historical validation/IBD, the active chain can still be behind
    // the branch being connected. Prefer the block-2 ancestor of the branch
    // under validation and only fall back to the local active chain snapshot.
    if (nHeight == 2 && pindexPrev && pindexPrev->nHeight == 1) {
        // H2 starts the deterministic cadence from H1. During header-first
        // sync H1 may not be connected to active_chain yet, so use the
        // branch ancestor passed by validation instead of falling back to H0.
        anchor = pindexPrev;
    } else if (nHeight > 2 && pindexPrev) {
        anchor = PoF::GetH2Anchor(pindexPrev);
    }

    if (!anchor) {
        if (nHeight >= 2 && active_chain.Height() >= 2) {
            anchor = active_chain[2];
        } else if (active_chain.Height() >= 1) {
            anchor = active_chain[1];
        } else {
            anchor = active_chain[0];
        }
    }

    int64_t slotStart = anchor->GetBlockTime();
    if (nHeight >= 2 && anchor->nHeight == 2) {
        slotStart = PoF::GetExpectedBlockTime(anchor, nHeight, params);
    } else {
        slotStart += int64_t(nHeight - anchor->nHeight) * params.nBlockTime;
    }
    int64_t slotEnd = slotStart + params.nBlockTime;
    int64_t fallbackTh = slotStart + params.nPoFTimeout;

    return {nHeight, slotStart, slotEnd, fallbackTh};
}

CadenceSlot GetCadenceSlot(int nHeight,
                           const Consensus::Params& params,
                           const CChain& active_chain)
{
    return GetCadenceSlot(nHeight, params, /*pindexPrev=*/nullptr, active_chain);
}


// ===================================================
// PoF timing validation.
// ===================================================

CadenceState GetGlobalCadenceState(int nHeight,
                                   const Consensus::Params& params,
                                   const CBlockIndex* pindexPrev,
                                   int64_t candidateTime)
{
    CadenceState st{false, false, false};

    // Genesis and block 1 are bootstrap-only and must not be evaluated against
    // the marketing timestamp of block 0. The deterministic cadence starts at h=2.
    if (nHeight <= 1) {
        st.time_ok = true;
        LogPrintf("PoF[GCS]: h=%d | bootstrap=true | cand=%lld | time_ok=true | fallback=false | oos=false\n",
                  nHeight, candidateTime);
        return st;
    }

    // Acceso seguro bajo cs_main
    CadenceSlot slot = WITH_LOCK(::cs_main, return GetCadenceSlot(nHeight, params, pindexPrev, g_chainman->ActiveChain()));

    if (candidateTime < slot.slotStart) {
        LogPrintf("PoF[GCS]: REJECT early | h=%d, cand=%lld < slotStart=%lld\n",
                  nHeight, candidateTime, slot.slotStart);
        return st;
    }

    if (candidateTime < slot.fallbackTh) {
        st.time_ok = true;
    } else if (candidateTime <= slot.slotEnd) {
        st.fallback = true;
    } else {
        st.out_of_slot = true;
        LogPrintf("PoF[GCS]: OUT OF SLOT | h=%d, cand=%lld > slotEnd=%lld\n",
                  nHeight, candidateTime, slot.slotEnd);
        return st;
    }

    LogPrintf("PoF[GCS]: h=%d | cand=%lld | slot=[%lld,%lld] | FB=%lld | "
              "time_ok=%s | fallback=%s | oos=%s\n",
              nHeight, candidateTime,
              slot.slotStart, slot.slotEnd, slot.fallbackTh,
              st.time_ok ? "true" : "false",
              st.fallback ? "true" : "false",
              st.out_of_slot ? "true" : "false");

    return st;
}

// merge de SetLocalState

void NodePoFStateDB::SetLocalState(const LocalNodeState& st)
{
    LOCK(m_mutex);

    // Update the full state.
    m_state.nodeId = st.nodeId;
    m_state.lastMineHeight = st.lastMineHeight;
    m_state.macHash = st.macHash;
    m_state.ipHash = st.ipHash;
    m_state.hwidHash = st.hwidHash;
    m_state.localSerial = st.localSerial;
    m_state.salt = st.salt;
    m_state.zki_ok = st.zki_ok;
    m_state.zki_hs_height = st.zki_hs_height;
    m_state.zki_hs_salt = st.zki_hs_salt;
    m_state.zki_hs_token = st.zki_hs_token;

    // --- PoF base ---
    m_state.counter = st.counter;
    m_state.seed = st.seed;
    m_state.nodeFingerPrint = st.nodeFingerPrint;
    m_state.fallback = st.fallback;
    m_state.out_of_slot = st.out_of_slot;

    LogPrintf("PoF[DB]: LocalState updated | counter=%d\n", m_state.counter);
}


// ===================================================
// Proof of Fairness mining.
// ===================================================
// Miner-side PoF eligibility logic.
// Determines whether a mining node may produce a block.
// Retained in the Validator Node as a protocol reference.
// Not invoked during validation of received blocks.

bool CanMineNow(const LocalNodeState& st,
                const Consensus::Params& params,
                const CBlockIndex* pindexPrev,
                const ChainstateManager& chainman)
{
    LocalNodeState st_mut = NodePoFStateDB::Get().GetLocalState();
    const int next_height = pindexPrev ? pindexPrev->nHeight + 1 : 0;

    LogPrintf("PoF[CanMineNow][Diag]: prev_height=%d next_height=%d counter=%d prev_fallback=%d zki_ok=%d\n",
              pindexPrev ? pindexPrev->nHeight : -1,
              next_height,
              st_mut.counter,
              (pindexPrev && (pindexPrev->nStatus & BLOCK_POF_FALLBACK)) ? 1 : 0,
              st.zki_ok ? 1 : 0);

    if (!st.zki_ok) {
        LogPrintf("PoF[CanMineNow]: ❌ ZKI challenge not solved. Mining disabled.\n");
        return false;
    }

    // Block 1 is allowed after genesis.
    if (pindexPrev->nHeight < 2) {
        NodePoFStateDB::Get().SetLocalState(st_mut);
        LogPrintf("PoF[CanMineNow]: genesis -> block 1 authorized.\n");
        return true;
    }

    int64_t candidateTime = GetTime();
    CadenceState cs = GetGlobalCadenceState(
        next_height,
        params,
        nullptr,
        candidateTime);

    LogPrintf("PoF[CanMineNow][Diag]: next_height=%d cand=%lld time_ok=%d fallback=%d oos=%d counter_before=%d\n",
              next_height,
              candidateTime,
              cs.time_ok ? 1 : 0,
              cs.fallback ? 1 : 0,
              cs.out_of_slot ? 1 : 0,
              st_mut.counter);

    // 2. Accept out-of-slot blocks for audit without breaking fairness.
    if (cs.out_of_slot) {
        NodePoFStateDB::Get().SetLocalState(st_mut);
        LogPrintf("PoF[CanMineNow]: ACCEPTED outside the slot (audited).\n");
        return true;
    }

    // 3. With fallback active, accept the block and mark it.
    if (cs.fallback) {
        NodePoFStateDB::Get().SetLocalState(st_mut);
        LogPrintf("PoF[CanMineNow]: ACCEPTED: fallback active.\n");
        return true;
    }

    // 4. It is too early to mine.
    if (!cs.time_ok) {
        LogPrintf("PoF[CanMineNow]: Mining rejected: too early.\n");
        return false;
    }

    // 5. A miner that already mined in this cycle cannot mine again.
    if (st_mut.counter != 0) {
        LogPrintf("PoF[CanMineNow]: Mining rejected: waiting for the miner's turn.\n");
        return false;
    }

    // 6. Normal case: authorized.
    NodePoFStateDB::Get().SetLocalState(st_mut);
    LogPrintf("PoF[CanMineNow]: ACCEPTED: normal mining.\n");

    return true;
}

// ===================================================
// PoF::CheckAutoResetCondition looks back through the chain for an IAAN reset.
// ===================================================

bool PoF::CheckAutoResetCondition(const CBlockIndex& pindexPrev, const Consensus::Params& params, int lastIAANHeight, bool includeCurrent)
{
    const int threshold = params.nFallbackResetThreshold;
    int consecutiveFB = 0;
    const CBlockIndex* pindex = &pindexPrev;

    if (!pindex) {
        LogPrintf("PoF[AutoReset]: ❌ pindexPrev nulo.\n");
        return false;
    }

    while (pindex && pindex->nHeight > lastIAANHeight) {
        if (pindex->nStatus & BLOCK_POF_FALLBACK) {
            consecutiveFB++;
            LogPrintf("PoF[AutoReset][Diag]: scan_height=%d consecutive_fb=%d threshold=%d includeCurrent=%d\n",
                      pindex->nHeight, consecutiveFB, threshold, includeCurrent ? 1 : 0);
            if (consecutiveFB >= threshold) {
                LogPrintf("PoF[AutoReset]: Threshold reached (%d consecutive blocks).\n", consecutiveFB);
                return true;
            }
        } else {
            // The sequence was interrupted; the condition is not met.
            if (consecutiveFB > 0)
                LogPrintf("PoF[AutoReset]: Sequence interrupted after %d fallback blocks.\n", consecutiveFB);
            return false;
        }
        pindex = pindex->pprev;
    }

    // The scan reached the end of the chain without meeting the threshold.
    if (consecutiveFB > 0)
        LogPrintf("PoF[AutoReset]: Chain tip reached with %d fallback blocks (threshold not reached).\n", consecutiveFB);

    return false;
}

int PoF::GetLastIAANHeight(const CBlockIndex* pindexPrev, const Consensus::Params& params)
{
    if (!pindexPrev) return 0;
    if (params.nFallbackResetThreshold <= 0) return 0;
    if (pindexPrev->nCachedLastIAANHeight >= 0) return pindexPrev->nCachedLastIAANHeight;

    for (const CBlockIndex* cursor = pindexPrev; cursor; cursor = cursor->pprev) {
        if (cursor->nStatus & BLOCK_POF_RESET_TRIGGER) {
            LogPrintf("DIAG: GetLastIAANHeight source=flag prev_h=%d iaan=%d\n",
                      pindexPrev->nHeight,
                      cursor->nHeight);
            const_cast<CBlockIndex*>(pindexPrev)->nCachedLastIAANHeight = cursor->nHeight;
            return cursor->nHeight;
        }
    }

    // Compatibility fallback for block indexes created before
    // BLOCK_POF_RESET_TRIGGER was persisted.
    std::vector<const CBlockIndex*> chain;
    for (const CBlockIndex* cursor = pindexPrev; cursor; cursor = cursor->pprev) {
        chain.push_back(cursor);
    }
    std::reverse(chain.begin(), chain.end());

    int last_iaan_height = 0;
    for (const CBlockIndex* cursor : chain) {
        if (!cursor || !cursor->pprev || cursor->nHeight <= 0) continue;

        int consecutive_fb = 0;
        for (const CBlockIndex* scan = cursor->pprev;
             scan && scan->nHeight > last_iaan_height;
             scan = scan->pprev) {
            if (scan->nStatus & BLOCK_POF_FALLBACK) {
                ++consecutive_fb;
                if (consecutive_fb >= params.nFallbackResetThreshold) {
                    last_iaan_height = cursor->nHeight;
                    break;
                }
            } else {
                break;
            }
        }
    }

    LogPrintf("DIAG: GetLastIAANHeight source=fallback prev_h=%d iaan=%d\n",
              pindexPrev->nHeight,
              last_iaan_height);
    const_cast<CBlockIndex*>(pindexPrev)->nCachedLastIAANHeight = last_iaan_height;
    return last_iaan_height;
}


// ===================================================
// Sign the presence seed.
// ===================================================

    
void StartFairnessThreads()
{
    LoadPresenceParams(); // Load the consensus parameters before starting threads.

    StartPresenceThread();
    LogPrintf("Fairness[Presence]: background ping active\n");

    // Other worker threads can be started here later.
}

void StopFairnessThreads()
{
    StopPresenceThread();
}
