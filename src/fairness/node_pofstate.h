// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef UNFT_NODE_POFSTATE_H
#define UNFT_NODE_POFSTATE_H
#include "fairness/pof.h"
#include "fairness/storage_receipt.h"
#include <optional>
#include <map>
#include <pubkey.h>
#include <serialize.h>
#include <string>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>

struct PoFBase;
struct PoFResult;

struct LocalNodeState : public PoFBase {
    uint64_t nodeId{0};
    int64_t lastMineHeight{-1};
    uint256 macHash;
    uint256 ipHash;
    uint256 hwidHash;
    std::string localSerial;
    std::string salt;
    bool zki_ok{false};
    uint32_t zki_hs_height{0};
    uint256 zki_hs_salt;
    uint256 zki_hs_token;
};

struct ZKITrustState {
    int score{100};
    int ban_until{0};
    int last_recover_height{0};
    int last_abuse_height{0};

    SERIALIZE_METHODS(ZKITrustState, obj)
    {
        READWRITE(obj.score,
                  obj.ban_until,
                  obj.last_recover_height,
                  obj.last_abuse_height);
    }
};

struct ZKITrustUndo {
    uint256 consensus_zki_id;
    bool had_state{false};
    ZKITrustState prev_state;

    SERIALIZE_METHODS(ZKITrustUndo, obj)
    {
        READWRITE(obj.consensus_zki_id,
                  obj.had_state,
                  obj.prev_state);
    }
};

struct PoFNodeState : public PoFBase {
    std::string salt; // hex string
};


class NodePoFStateDB
{
public:
    static NodePoFStateDB& Get()
    {
        static NodePoFStateDB instance;
        return instance;
    }

    // Local node state.
    void SetLocalState(const LocalNodeState& st)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    LocalNodeState GetLocalState() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)

    {
        LOCK(m_mutex);
        return m_state;
    }

    // --- Resultados PoF ---
    void SetPoFResult(const uint256& hash, const PoFResult& r)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_results[hash] = r;
        m_last = r;
    }

    std::optional<PoFResult> GetPoFResult(const uint256& hash) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)

    {
        LOCK(m_mutex);

        auto it = m_results.find(hash);
        if (it == m_results.end()) {
            return std::nullopt;
        }

        return it->second;
    }

    PoFResult GetLastPoFResult() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)

    {
        LOCK(m_mutex);
        return m_last;
    }

    void SetFallback(bool value)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_state.fallback = value;
    }

    void SetZKIOk(bool value)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_state.zki_ok = value;
    }

    bool SetLocalHSToken(const uint256& token, const uint256& salt, uint32_t hs_height)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool GetLocalHSToken(uint256& token, uint256& salt, uint32_t& hs_height) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool StoreHSToken(const uint256& token, int height)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool GetHSTokenHeight(const uint256& token, int& height) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool EraseHSToken(const uint256& token)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool MarkHSTokenUsed(const uint256& token, int height)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool IsHSTokenUsed(const uint256& token) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool UnmarkHSTokenUsed(const uint256& token)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    bool GetZkiTrustState(const uint256& zki_id, ZKITrustState& out) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool SetZkiTrustState(const uint256& zki_id, const ZKITrustState& st)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool EraseZkiTrustState(const uint256& zki_id)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool IsZkiBanned(const uint256& zki_id, int height) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool WriteZkiTrustUndo(const uint256& block_hash, const ZKITrustUndo& undo)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool ReadZkiTrustUndo(const uint256& block_hash, ZKITrustUndo& undo) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool EraseZkiTrustUndo(const uint256& block_hash)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void SetDNVMSeed(const std::string& seed)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void SetSalt(const std::string& salt)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool SetCounter(int counter)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    int GetCounter() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void StoreCommittee(int height, const std::vector<uint256>& committee, const uint256& hash)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool StoreHostSet(uint32_t shard_epoch, const std::vector<CPubKey>& hosts)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool LoadHostSet(uint32_t shard_epoch, std::vector<CPubKey>& out) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool StoreStorageReceipt(const StorageReceipt& receipt)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool GetStorageReceiptsById(const uint256& storage_id,
                                std::vector<StorageReceipt>& out,
                                std::optional<uint32_t> epoch = std::nullopt) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    bool GetStorageReceiptsByNode(const uint256& storage_zki_root,
                                  std::vector<StorageReceipt>& out,
                                  std::optional<uint32_t> epoch = std::nullopt) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool GetStorageReceiptsByEpoch(uint32_t epoch, std::vector<StorageReceipt>& out) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    std::string LoadPoFSalt()
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    uint64_t LoadNodeIdFromDB()
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::string LoadSeedFromDB() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    int LoadCounter()
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);


private:
    NodePoFStateDB() = default;

    mutable Mutex m_mutex;
    LocalNodeState m_state;
    std::map<uint256, PoFResult> m_results;
    PoFResult m_last;

    bool m_iaan_pending{false};
};

// --- Funciones globales ---
void InitPoFDb(const fs::path& datadir);
uint256 LoadMacHash();
uint256 LoadIpHash();
uint256 LoadHWID();
std::string LoadLocalSerial();
uint256 ComputeNodeFingerPrint(const uint256& hwid, const std::string& serial);
std::string LoadPoFSalt();


#endif // UNFT_NODE_POFSTATE_H
