#include <nft/state_db.h>

#include <set>
#include <map>

namespace UNFT {
namespace {

constexpr uint8_t DB_STATE{'s'};
constexpr uint8_t DB_UNDO{'u'};
constexpr uint8_t DB_BEST{'B'};

auto StateKey(const Key32& id) { return std::pair{DB_STATE, id}; }
auto UndoKey(const uint256& block_hash) { return std::pair{DB_UNDO, block_hash}; }

} // namespace

StateDB::StateDB(DBParams params) : m_db{std::make_unique<CDBWrapper>(std::move(params))} {}

std::optional<NFTState> StateDB::ReadState(const Key32& id) const
{
    NFTState state;
    if (!m_db->Read(StateKey(id), state)) return std::nullopt;
    return state;
}

uint256 StateDB::BestBlock() const
{
    uint256 result;
    m_db->Read(DB_BEST, result);
    return result;
}

bool StateDB::ValidateTransaction(const CTransaction& tx, const Consensus::Params& params,
                                  const Key32& genesis, uint32_t height,
                                  std::optional<Key32>& nft_id, std::string& error) const
{
    nft_id.reset();
    StateEvent event;
    uint32_t event_output{0};
    error.clear();
    if (!ExtractStateEvent(tx, params, event, event_output, error)) {
        if (error == "NFT state event not found") {
            error.clear();
            return true;
        }
        return false;
    }
    if (!ValidateTransactionBinding(tx, event_output, event, genesis, height, error)) return false;
    StateView view;
    if (const auto state = ReadState(event.nft_id)) view.Load(event.nft_id, *state);
    Key32 txid;
    const uint256 hash = tx.GetHash();
    std::copy(hash.begin(), hash.end(), txid.begin());
    if (!view.ValidateAndApply(event, txid, error)) return false;
    nft_id = event.nft_id;
    error.clear();
    return true;
}

bool StateDB::PrepareBlock(const CBlock& block, const Consensus::Params& params,
                           const Key32& genesis, uint32_t height,
                           PreparedBlockState& prepared, std::string& error) const
{
    StateView view;
    std::set<Key32> loaded;
    std::vector<std::pair<StateEvent, Key32>> events;
    for (const auto& tx_ref : block.vtx) {
        const CTransaction& tx = *tx_ref;
        StateEvent event;
        uint32_t event_output{0};
        error.clear();
        if (!ExtractStateEvent(tx, params, event, event_output, error)) {
            if (error == "NFT state event not found") continue;
            return false;
        }
        if (!ValidateTransactionBinding(tx, event_output, event, genesis, height, error)) return false;
        if (loaded.insert(event.nft_id).second) {
            if (const auto state = ReadState(event.nft_id)) view.Load(event.nft_id, *state);
        }
        Key32 txid;
        const uint256 hash = tx.GetHash();
        std::copy(hash.begin(), hash.end(), txid.begin());
        events.emplace_back(std::move(event), txid);
    }

    PreparedBlockState candidate;
    if (!view.ValidateAndApplyBlock(events, candidate.undo, error)) return false;
    std::set<Key32> changed;
    for (const auto& entry : candidate.undo) changed.insert(entry.nft_id);
    candidate.changes.reserve(changed.size());
    for (const auto& id : changed) {
        const NFTState* state = view.Get(id);
        if (!state) { error = "NFT state transition removed record"; return false; }
        candidate.changes.emplace_back(id, *state);
    }
    prepared = std::move(candidate);
    error.clear();
    return true;
}

bool StateDB::Reconcile(const std::vector<CanonicalBlock>& chain,
                        const Consensus::Params& params, const Key32& genesis,
                        std::string& error)
{
    std::map<uint256, size_t> positions;
    for (size_t i = 0; i < chain.size(); ++i) {
        if (chain[i].hash.IsNull() || (i > 0 && chain[i].height != chain[i - 1].height + 1) ||
            !positions.emplace(chain[i].hash, i).second) {
            error = "invalid canonical NFT replay chain";
            return false;
        }
    }

    uint256 tip = BestBlock();
    while (!tip.IsNull() && !positions.contains(tip)) {
        if (!DisconnectBlock(tip)) {
            error = "unable to roll back NFT state to canonical chain";
            return false;
        }
        tip = BestBlock();
    }

    size_t next{0};
    if (!tip.IsNull()) next = positions.at(tip) + 1;
    for (; next < chain.size(); ++next) {
        const CanonicalBlock& entry = chain[next];
        PreparedBlockState prepared;
        if (!PrepareBlock(entry.block, params, genesis, entry.height, prepared, error)) return false;
        if (prepared.undo.empty()) continue;
        if (!CommitBlock(entry.hash, tip, prepared.changes, prepared.undo)) {
            error = "unable to commit replayed NFT state";
            return false;
        }
        tip = entry.hash;
    }
    error.clear();
    return true;
}

bool StateDB::CommitBlock(const uint256& block_hash, const uint256& previous_tip,
                          const std::vector<std::pair<Key32, NFTState>>& changes,
                          const BlockStateUndo& undo)
{
    if (block_hash.IsNull() || BestBlock() != previous_tip) return false;
    CDBBatch batch(*m_db);
    for (const auto& [id, state] : changes) batch.Write(StateKey(id), state);
    batch.Write(UndoKey(block_hash), PersistentBlockUndo{previous_tip, undo});
    batch.Write(DB_BEST, block_hash);
    return m_db->WriteBatch(batch, true);
}

bool StateDB::DisconnectBlock(const uint256& block_hash)
{
    if (block_hash.IsNull() || BestBlock() != block_hash) return false;
    PersistentBlockUndo undo;
    if (!m_db->Read(UndoKey(block_hash), undo)) return false;
    CDBBatch batch(*m_db);
    for (auto it = undo.entries.rbegin(); it != undo.entries.rend(); ++it) {
        if (it->existed) batch.Write(StateKey(it->nft_id), it->previous);
        else batch.Erase(StateKey(it->nft_id));
    }
    batch.Erase(UndoKey(block_hash));
    batch.Write(DB_BEST, undo.previous_tip);
    return m_db->WriteBatch(batch, true);
}

} // namespace UNFT
