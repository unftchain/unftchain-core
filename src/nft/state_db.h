#pragma once

#include <dbwrapper.h>
#include <nft/state.h>
#include <primitives/block.h>
#include <uint256.h>

#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace UNFT {

struct PersistentBlockUndo {
    uint256 previous_tip;
    BlockStateUndo entries;

    SERIALIZE_METHODS(PersistentBlockUndo, obj) { READWRITE(obj.previous_tip, obj.entries); }
};

struct PreparedBlockState {
    std::vector<std::pair<Key32, NFTState>> changes;
    BlockStateUndo undo;
};

struct CanonicalBlock {
    uint256 hash;
    uint32_t height{0};
    CBlock block;
};

class StateDB {
public:
    explicit StateDB(DBParams params);

    std::optional<NFTState> ReadState(const Key32& id) const;
    uint256 BestBlock() const;
    bool ValidateTransaction(const CTransaction& tx, const Consensus::Params& params,
                             const Key32& genesis, uint32_t height,
                             std::optional<Key32>& nft_id, std::string& error) const;
    bool PrepareBlock(const CBlock& block, const Consensus::Params& params,
                      const Key32& genesis, uint32_t height,
                      PreparedBlockState& prepared, std::string& error) const;
    bool Reconcile(const std::vector<CanonicalBlock>& chain,
                   const Consensus::Params& params, const Key32& genesis,
                   std::string& error);
    bool CommitBlock(const uint256& block_hash, const uint256& previous_tip,
                     const std::vector<std::pair<Key32, NFTState>>& changes,
                     const BlockStateUndo& undo);
    bool DisconnectBlock(const uint256& block_hash);

private:
    std::unique_ptr<CDBWrapper> m_db;
};

} // namespace UNFT
