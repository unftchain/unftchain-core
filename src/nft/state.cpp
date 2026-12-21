#include <nft/state.h>

#include <crypto/sha256.h>
#include <consensus/amount.h>
#include <hash.h>
#include <nft/unft_protocol.h>
#include <pubkey.h>
#include <script/script.h>

#include <algorithm>
#include <limits>

namespace UNFT {
namespace {

constexpr uint8_t FORMAT_VERSION{2};

enum Tag : uint8_t {
    VERSION = 1, OPERATION, GENESIS, NFT_ID, SEQUENCE, PREVIOUS_TXID,
    ISSUER_KEY, OWNER_KEY, NEXT_OWNER_KEY, NONCE, METADATA_HASH, PRICE,
    SELLER_SCRIPT_HASH, SELLER_OUTPUT, EXPIRY_HEIGHT, TX_COMMITMENT, AUTHORIZATION,
};

bool IsZero(const Key32& value) { return std::ranges::all_of(value, [](unsigned char b) { return b == 0; }); }

void PutBE(std::vector<unsigned char>& out, uint64_t value, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i) out.push_back((value >> (8 * (bytes - i - 1))) & 0xff);
}

uint64_t ReadBE(std::span<const unsigned char> in)
{
    uint64_t value{0};
    for (unsigned char byte : in) value = (value << 8) | byte;
    return value;
}

void Field(std::vector<unsigned char>& out, uint8_t tag, std::span<const unsigned char> value)
{
    out.push_back(tag);
    PutBE(out, value.size(), 2);
    out.insert(out.end(), value.begin(), value.end());
}

template <size_t N>
void FixedField(std::vector<unsigned char>& out, uint8_t tag, const std::array<unsigned char, N>& value)
{
    Field(out, tag, value);
}

Key32 SHA256(std::span<const unsigned char> bytes)
{
    Key32 result;
    CSHA256().Write(bytes.data(), bytes.size()).Finalize(result.data());
    return result;
}

bool ValidKey(const Key32& key) { return !IsZero(key) && XOnlyPubKey(key).IsFullyValid(); }

} // namespace

std::vector<unsigned char> EncodeStateEvent(const StateEvent& e, bool include_signature)
{
    std::vector<unsigned char> out;
    const std::array<unsigned char, 1> version{FORMAT_VERSION};
    const std::array<unsigned char, 1> operation{static_cast<uint8_t>(e.operation)};
    Field(out, VERSION, version);
    Field(out, OPERATION, operation);
    FixedField(out, GENESIS, e.network_genesis);
    FixedField(out, NFT_ID, e.nft_id);
    std::array<unsigned char, 8> sequence{};
    for (size_t i = 0; i < 8; ++i) sequence[i] = (e.sequence >> (8 * (7 - i))) & 0xff;
    Field(out, SEQUENCE, sequence);
    FixedField(out, PREVIOUS_TXID, e.previous_txid);
    FixedField(out, ISSUER_KEY, e.issuer_key);
    FixedField(out, OWNER_KEY, e.owner_key);
    FixedField(out, NEXT_OWNER_KEY, e.next_owner_key);
    FixedField(out, NONCE, e.nonce);
    FixedField(out, METADATA_HASH, e.metadata_hash);
    std::array<unsigned char, 8> price{};
    for (size_t i = 0; i < 8; ++i) price[i] = (e.price_atoms >> (8 * (7 - i))) & 0xff;
    Field(out, PRICE, price);
    FixedField(out, SELLER_SCRIPT_HASH, e.seller_script_hash);
    std::array<unsigned char, 4> seller{}, expiry{};
    for (size_t i = 0; i < 4; ++i) {
        seller[i] = (e.seller_output >> (8 * (3 - i))) & 0xff;
        expiry[i] = (e.expiry_height >> (8 * (3 - i))) & 0xff;
    }
    Field(out, SELLER_OUTPUT, seller);
    Field(out, EXPIRY_HEIGHT, expiry);
    FixedField(out, TX_COMMITMENT, e.transaction_commitment);
    if (include_signature) FixedField(out, AUTHORIZATION, e.authorization);
    return out;
}

bool DecodeStateEvent(std::span<const unsigned char> bytes, StateEvent& e, std::string& error)
{
    std::map<uint8_t, std::span<const unsigned char>> fields;
    uint8_t previous_tag{0};
    while (!bytes.empty()) {
        if (bytes.size() < 3) { error = "truncated TLV"; return false; }
        const uint8_t tag = bytes[0];
        const uint16_t length = (uint16_t(bytes[1]) << 8) | bytes[2];
        bytes = bytes.subspan(3);
        if (tag <= previous_tag || length > bytes.size()) { error = "non-canonical TLV"; return false; }
        fields.emplace(tag, bytes.first(length));
        previous_tag = tag;
        bytes = bytes.subspan(length);
    }
    const std::array<size_t, 17> sizes{1,1,32,32,8,32,32,32,32,32,32,8,32,4,4,32,64};
    for (uint8_t tag = VERSION; tag <= AUTHORIZATION; ++tag) {
        if (!fields.contains(tag) || fields[tag].size() != sizes[tag - 1]) { error = "missing or invalid field"; return false; }
    }
    if (fields.size() != sizes.size() || fields[VERSION][0] != FORMAT_VERSION || fields[OPERATION][0] < 1 || fields[OPERATION][0] > 4) {
        error = "unsupported event"; return false;
    }
    e.operation = static_cast<EventOperation>(fields[OPERATION][0]);
    auto copy32 = [&](uint8_t tag, Key32& out) { std::ranges::copy(fields[tag], out.begin()); };
    copy32(GENESIS, e.network_genesis); copy32(NFT_ID, e.nft_id); copy32(PREVIOUS_TXID, e.previous_txid);
    copy32(ISSUER_KEY, e.issuer_key); copy32(OWNER_KEY, e.owner_key); copy32(NEXT_OWNER_KEY, e.next_owner_key);
    copy32(NONCE, e.nonce); copy32(METADATA_HASH, e.metadata_hash); copy32(SELLER_SCRIPT_HASH, e.seller_script_hash);
    copy32(TX_COMMITMENT, e.transaction_commitment);
    std::ranges::copy(fields[AUTHORIZATION], e.authorization.begin());
    e.sequence = ReadBE(fields[SEQUENCE]); e.price_atoms = ReadBE(fields[PRICE]);
    e.seller_output = ReadBE(fields[SELLER_OUTPUT]); e.expiry_height = ReadBE(fields[EXPIRY_HEIGHT]);
    return true;
}

Key32 DeriveNFTID(const StateEvent& mint)
{
    static constexpr std::string_view domain{"UNFT NFT ID v2"};
    std::vector<unsigned char> data(domain.begin(), domain.end());
    data.insert(data.end(), mint.network_genesis.begin(), mint.network_genesis.end());
    data.insert(data.end(), mint.issuer_key.begin(), mint.issuer_key.end());
    data.insert(data.end(), mint.nonce.begin(), mint.nonce.end());
    data.insert(data.end(), mint.metadata_hash.begin(), mint.metadata_hash.end());
    return SHA256(data);
}

uint256 AuthorizationHash(const StateEvent& event)
{
    static constexpr std::string_view domain{"UNFT NFT authorization v2"};
    std::vector<unsigned char> data(domain.begin(), domain.end());
    const auto body = EncodeStateEvent(event, false);
    data.insert(data.end(), body.begin(), body.end());
    return uint256{SHA256(data)};
}

bool ExtractStateEvent(const CTransaction& tx, const Consensus::Params& params,
                       StateEvent& event, uint32_t& event_output, std::string& error)
{
    const auto magic = Magic(params);
    bool found{false};
    for (uint32_t index = 0; index < tx.vout.size(); ++index) {
        const CScript& script = tx.vout[index].scriptPubKey;
        CScript::const_iterator it = script.begin();
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!script.GetOp(it, opcode) || opcode != OP_RETURN || !script.GetOp(it, opcode, data)) continue;
        if (!HasMagicPrefix(data, params) || data.size() <= magic.size() + 1 || data[magic.size()] != Version(params)) continue;
        const auto body = std::span<const unsigned char>(data).subspan(magic.size() + 1);
        // JSON/U1 and unrelated UNFT payloads are not v2 state events.
        if (body.size() < 4 || body[0] != VERSION || body[1] != 0 || body[2] != 1 || body[3] != FORMAT_VERSION) continue;
        if (found) { error = "multiple NFT state events"; return false; }
        if (!DecodeStateEvent(body, event, error)) return false;
        event_output = index;
        found = true;
    }
    if (!found) error = "NFT state event not found";
    return found;
}

Key32 ComputeTransactionCommitment(const CTransaction& tx, uint32_t event_output,
                                   const StateEvent& event)
{
    HashWriter writer;
    writer << std::string("UNFT NFT transaction commitment v2") << tx.version << tx.nLockTime;
    for (const auto& input : tx.vin) writer << input.prevout << input.nSequence;
    for (uint32_t index = 0; index < tx.vout.size(); ++index) {
        if (index == event_output) continue;
        writer << index << tx.vout[index].nValue << tx.vout[index].scriptPubKey;
    }
    StateEvent unsigned_event = event;
    unsigned_event.transaction_commitment.fill(0);
    unsigned_event.authorization.fill(0);
    writer << EncodeStateEvent(unsigned_event, false);
    const uint256 digest = writer.GetSHA256();
    Key32 result;
    std::copy(digest.begin(), digest.end(), result.begin());
    return result;
}

bool ValidateTransactionBinding(const CTransaction& tx, uint32_t event_output,
                                const StateEvent& event, const Key32& genesis,
                                uint32_t height, std::string& error)
{
    if (event_output >= tx.vout.size() || tx.vout[event_output].nValue != 0 || event.network_genesis != genesis) {
        error = "invalid event network/output"; return false;
    }
    if (event.transaction_commitment != ComputeTransactionCommitment(tx, event_output, event)) {
        error = "transaction commitment mismatch"; return false;
    }
    if (event.expiry_height != 0 && height > event.expiry_height) {
        error = "event expired"; return false;
    }
    if (event.operation == EventOperation::SALE) {
        if (event.price_atoms > static_cast<uint64_t>(MAX_MONEY) ||
            event.seller_output >= tx.vout.size() || event.seller_output == event_output ||
            tx.vout[event.seller_output].nValue != static_cast<int64_t>(event.price_atoms)) {
            error = "incorrect seller payment"; return false;
        }
        const auto script = std::span<const unsigned char>(tx.vout[event.seller_output].scriptPubKey.data(), tx.vout[event.seller_output].scriptPubKey.size());
        if (SHA256(script) != event.seller_script_hash) { error = "incorrect seller destination"; return false; }
    }
    return true;
}

bool VerifyAuthorization(const StateEvent& event)
{
    const Key32& signer = event.operation == EventOperation::MINT ? event.issuer_key : event.owner_key;
    return ValidKey(signer) && XOnlyPubKey(signer).VerifySchnorr(AuthorizationHash(event), event.authorization);
}

const NFTState* StateView::Get(const Key32& id) const
{
    const auto it = m_state.find(id);
    return it == m_state.end() ? nullptr : &it->second;
}

void StateView::Load(const Key32& id, const NFTState& state)
{
    m_state.insert_or_assign(id, state);
}

bool StateView::ValidateAndApply(const StateEvent& event, const Key32& event_txid, std::string& error,
                                 StateUndoEntry* undo)
{
    if (IsZero(event.network_genesis) || IsZero(event_txid) || !VerifyAuthorization(event)) { error = "invalid authorization"; return false; }
    const NFTState* current = Get(event.nft_id);
    if (undo) {
        undo->nft_id = event.nft_id;
        undo->existed = current != nullptr;
        if (current) undo->previous = *current;
    }
    if (event.operation == EventOperation::MINT) {
        if (current || event.sequence != 0 || !IsZero(event.previous_txid) || event.nft_id != DeriveNFTID(event) ||
            !ValidKey(event.issuer_key) || !ValidKey(event.next_owner_key) || !IsZero(event.owner_key) ||
            IsZero(event.nonce) || IsZero(event.metadata_hash) || event.price_atoms != 0 ||
            !IsZero(event.seller_script_hash) || event.seller_output != 0 || event.expiry_height != 0) {
            error = "invalid mint"; return false;
        }
        m_state[event.nft_id] = NFTState{event.issuer_key, event.next_owner_key, 0, event_txid, event.metadata_hash, false};
        return true;
    }
    if (!current || current->burned || event.previous_txid != current->last_event_txid ||
        event.sequence != current->sequence + 1 || event.owner_key != current->owner_key || event.issuer_key != current->issuer_key) {
        error = "invalid continuity"; return false;
    }
    if (event.operation == EventOperation::SALE &&
        (event.price_atoms == 0 || event.price_atoms > static_cast<uint64_t>(MAX_MONEY) ||
         IsZero(event.seller_script_hash) || !ValidKey(event.next_owner_key) ||
         !IsZero(event.nonce) || !IsZero(event.metadata_hash))) {
        error = "invalid sale terms"; return false;
    }
    if (event.operation == EventOperation::TRANSFER &&
        (event.price_atoms != 0 || !ValidKey(event.next_owner_key) ||
         !IsZero(event.nonce) || !IsZero(event.metadata_hash) ||
         !IsZero(event.seller_script_hash) || event.seller_output != 0 || event.expiry_height != 0)) {
        error = "invalid transfer terms"; return false;
    }
    if (event.operation == EventOperation::BURN &&
        (event.price_atoms != 0 || !IsZero(event.next_owner_key) ||
         !IsZero(event.nonce) || !IsZero(event.metadata_hash) ||
         !IsZero(event.seller_script_hash) || event.seller_output != 0 || event.expiry_height != 0)) {
        error = "invalid burn terms"; return false;
    }
    NFTState next = *current;
    next.sequence = event.sequence; next.last_event_txid = event_txid;
    if (event.operation == EventOperation::BURN) next.burned = true;
    else next.owner_key = event.next_owner_key;
    m_state[event.nft_id] = next;
    return true;
}

bool StateView::ValidateAndApplyBlock(const std::vector<std::pair<StateEvent, Key32>>& events,
                                      BlockStateUndo& undo, std::string& error)
{
    StateView candidate = *this;
    BlockStateUndo candidate_undo;
    candidate_undo.reserve(events.size());
    for (const auto& [event, txid] : events) {
        StateUndoEntry entry;
        if (!candidate.ValidateAndApply(event, txid, error, &entry)) return false;
        candidate_undo.push_back(entry);
    }
    m_state.swap(candidate.m_state);
    undo = std::move(candidate_undo);
    return true;
}

bool StateView::DisconnectBlock(const BlockStateUndo& undo, std::string& error)
{
    std::set<Key32> restored;
    for (auto it = undo.rbegin(); it != undo.rend(); ++it) {
        if (!restored.insert(it->nft_id).second) {
            // Multiple events for one NFT in a block are restored one-by-one in
            // reverse order and are therefore expected.
        }
        if (it->existed) m_state[it->nft_id] = it->previous;
        else m_state.erase(it->nft_id);
    }
    error.clear();
    return true;
}

} // namespace UNFT
