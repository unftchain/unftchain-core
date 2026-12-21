#pragma once

#include <uint256.h>
#include <consensus/params.h>
#include <primitives/transaction.h>
#include <serialize.h>

#include <array>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace UNFT {

using Key32 = std::array<unsigned char, 32>;
using Signature64 = std::array<unsigned char, 64>;

enum class EventOperation : uint8_t { MINT = 1, TRANSFER = 2, SALE = 3, BURN = 4 };

struct StateEvent {
    EventOperation operation{EventOperation::MINT};
    Key32 network_genesis{};
    Key32 nft_id{};
    uint64_t sequence{0};
    Key32 previous_txid{};
    Key32 issuer_key{};
    Key32 owner_key{};
    Key32 next_owner_key{};
    Key32 nonce{};
    Key32 metadata_hash{};
    uint64_t price_atoms{0};
    Key32 seller_script_hash{};
    uint32_t seller_output{0};
    uint32_t expiry_height{0};
    Key32 transaction_commitment{};
    Signature64 authorization{};
};

struct NFTState {
    Key32 issuer_key{};
    Key32 owner_key{};
    uint64_t sequence{0};
    Key32 last_event_txid{};
    Key32 metadata_hash{};
    bool burned{false};

    SERIALIZE_METHODS(NFTState, obj)
    {
        READWRITE(obj.issuer_key, obj.owner_key, obj.sequence, obj.last_event_txid,
                  obj.metadata_hash, obj.burned);
    }
};

struct StateUndoEntry {
    Key32 nft_id{};
    bool existed{false};
    NFTState previous{};

    SERIALIZE_METHODS(StateUndoEntry, obj)
    {
        READWRITE(obj.nft_id, obj.existed, obj.previous);
    }
};

using BlockStateUndo = std::vector<StateUndoEntry>;

std::vector<unsigned char> EncodeStateEvent(const StateEvent& event, bool include_signature = true);
bool DecodeStateEvent(std::span<const unsigned char> bytes, StateEvent& event, std::string& error);
Key32 DeriveNFTID(const StateEvent& mint);
uint256 AuthorizationHash(const StateEvent& event);
bool VerifyAuthorization(const StateEvent& event);
bool ExtractStateEvent(const CTransaction& tx, const Consensus::Params& params,
                       StateEvent& event, uint32_t& event_output, std::string& error);
Key32 ComputeTransactionCommitment(const CTransaction& tx, uint32_t event_output,
                                   const StateEvent& event);
bool ValidateTransactionBinding(const CTransaction& tx, uint32_t event_output,
                                const StateEvent& event, const Key32& genesis,
                                uint32_t height, std::string& error);

class StateView {
public:
    const NFTState* Get(const Key32& id) const;
    void Load(const Key32& id, const NFTState& state);
    bool ValidateAndApply(const StateEvent& event, const Key32& event_txid, std::string& error,
                          StateUndoEntry* undo = nullptr);
    bool ValidateAndApplyBlock(const std::vector<std::pair<StateEvent, Key32>>& events,
                               BlockStateUndo& undo, std::string& error);
    bool DisconnectBlock(const BlockStateUndo& undo, std::string& error);
    size_t Size() const { return m_state.size(); }

private:
    std::map<Key32, NFTState> m_state;
};

} // namespace UNFT
