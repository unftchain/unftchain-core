#include <nft/nft_rpc.h>

#include <chainparams.h>
#include <common/args.h>
#include <consensus/params.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <fairness/pof.h>
#include <kernel/chainparams.h>
#include <key_io.h>
#include <nft/nft_validator.h>
#include <nft/state.h>
#include <nft/unft_protocol.h>
#include <policy/policy.h>
#include <random.h>
#include <rpc/util.h>
#include <rpc/server_util.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <streams.h>
#include <univalue.h>
#include <util/moneystr.h>
#include <wallet/coincontrol.h>
#include <wallet/coinselection.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <validation.h>

#include <algorithm>
#include <limits>
#include <optional>
#include <tuple>
#include <vector>

using namespace wallet;

namespace {

UNFT::Key32 ParseKey32(const UniValue& value, const char* field)
{
    if (!value.isStr() || value.get_str().size() != 64 || !IsHex(value.get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be exactly 32 bytes of hex", field));
    }
    UNFT::Key32 result;
    const auto bytes = ParseHex(value.get_str());
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}

UNFT::Key32 ParseXOnlyKey(const UniValue& value, const char* field)
{
    const UNFT::Key32 key = ParseKey32(value, field);
    if (!XOnlyPubKey{key}.IsFullyValid()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("%s is not a valid x-only public key", field));
    }
    return key;
}

bool IsZeroKey32(const UNFT::Key32& value)
{
    return std::ranges::all_of(value, [](unsigned char byte) { return byte == 0; });
}

std::string Key32Hex(const UNFT::Key32& value)
{
    return HexStr(value);
}

std::string TxidHex(const UNFT::Key32& value)
{
    uint256 txid;
    std::copy(value.begin(), value.end(), txid.begin());
    return txid.GetHex();
}

CKey WalletKeyForAddress(CWallet& wallet, const std::string& address)
{
    const CTxDestination destination = DecodeDestination(address);
    if (!IsValidDestination(destination)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid signer address");
    }
    CKeyID key_id;
    if (const auto* pkh = std::get_if<PKHash>(&destination)) key_id = ToKeyID(*pkh);
    if (const auto* wpkh = std::get_if<WitnessV0KeyHash>(&destination)) key_id = ToKeyID(*wpkh);
    if (key_id.IsNull()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "NFT v2 signer must be a P2PKH or P2WPKH wallet address");
    }
    const CScript script = GetScriptForDestination(destination);
    CPubKey pubkey;
    const auto solving_provider = wallet.GetSolvingProvider(script);
    if (!solving_provider || !solving_provider->GetPubKey(key_id, pubkey)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Public key for NFT v2 signer is not available");
    }
    for (ScriptPubKeyMan* spkm : wallet.GetScriptPubKeyMans(script)) {
        if (auto* descriptor = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)) {
            const auto provider = descriptor->GetSigningProvider(pubkey);
            CKey key;
            if (provider && provider->GetKey(key_id, key)) return key;
        }
        if (auto* legacy = dynamic_cast<LegacyScriptPubKeyMan*>(spkm)) {
            CKey key;
            if (legacy->GetKey(key_id, key)) return key;
        }
    }
    throw JSONRPCError(RPC_WALLET_ERROR, "Private key for NFT v2 signer is not available");
}

UNFT::Key32 XOnlyKey(const CKey& key)
{
    UNFT::Key32 result;
    const XOnlyPubKey pubkey{key.GetPubKey()};
    std::copy(pubkey.begin(), pubkey.end(), result.begin());
    return result;
}

void SignNFTEvent(UNFT::StateEvent& event, const CKey& key)
{
    uint256 aux;
    GetRandBytes(aux);
    if (!key.SignSchnorr(UNFT::AuthorizationHash(event), event.authorization, nullptr, aux)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Could not create NFT v2 authorization");
    }
}

CMutableTransaction DecodeNFTDraft(const UniValue& raw_tx, uint32_t event_output)
{
    CMutableTransaction tx;
    if (!DecodeHexTx(tx, raw_tx.get_str(), /*try_no_witness=*/true, /*try_witness=*/true)) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    }
    if (event_output >= tx.vout.size() || tx.vout[event_output].nValue != 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "event_output must select an existing zero-value placeholder output");
    }
    return tx;
}

void InstallNFTEvent(CMutableTransaction& tx, uint32_t event_output, UNFT::StateEvent& event, const CKey& signer)
{
    event.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{tx}, event_output, event);
    SignNFTEvent(event, signer);
    std::vector<unsigned char> payload;
    UNFT::AppendMagicAndVersion(payload, Params().GetConsensus());
    const auto encoded = UNFT::EncodeStateEvent(event);
    payload.insert(payload.end(), encoded.begin(), encoded.end());
    tx.vout[event_output].scriptPubKey = CScript() << OP_RETURN << payload;
}

UniValue NFTV2Result(const CMutableTransaction& tx, const UNFT::StateEvent& event)
{
    UniValue result(UniValue::VOBJ);
    const CTransaction immutable_tx{tx};
    result.pushKV("hex", EncodeHexTx(immutable_tx));
    result.pushKV("txid", immutable_tx.GetHash().GetHex());
    result.pushKV("nft_id", Key32Hex(event.nft_id));
    result.pushKV("sequence", event.sequence);
    result.pushKV("owner_key", Key32Hex(event.next_owner_key));
    result.pushKV("authorization_hash", UNFT::AuthorizationHash(event).GetHex());
    result.pushKV("transaction_commitment", Key32Hex(event.transaction_commitment));
    return result;
}

std::optional<std::string> ExtractUNFTJson(const CTransaction& tx)
{
    const auto magic = UNFT::Magic(Params().GetConsensus());
    for (const auto& txout : tx.vout) {
        std::vector<std::vector<unsigned char>> solutions;
        TxoutType which_type = Solver(txout.scriptPubKey, solutions);
        if (which_type != TxoutType::NULL_DATA) continue;

        CScript::const_iterator it = txout.scriptPubKey.begin();
        opcodetype opcode;
        std::vector<unsigned char> data;

        if (!txout.scriptPubKey.GetOp(it, opcode, data) || opcode != OP_RETURN) continue;
        if (!txout.scriptPubKey.GetOp(it, opcode, data) || data.empty()) continue;

        if (!UNFT::HasMagicPrefix(data, Params().GetConsensus())) continue;
        if (data.size() <= magic.size() + 1) continue;

        return std::string(data.begin() + magic.size() + 1, data.end());
    }
    return std::nullopt;
}

bool DecodeUNFTFromTx(const CTransaction& tx, UNFT::UNFTData& out)
{
    const auto json = ExtractUNFTJson(tx);
    return json && UNFT::DecodeUNFTPayload(*json, out) && UNFT::CheckUNFTBox(out);
}

bool FindPrimaryNFTOutput(
    const CWallet& wallet,
    const CTransaction& tx,
    CTxDestination& owner_dest,
    CAmount& owner_value)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    for (const auto& txout : tx.vout) {
        if (txout.scriptPubKey.IsUnspendable()) continue;
        if (OutputIsChange(wallet, txout)) continue;

        CTxDestination dest;
        if (!ExtractDestination(txout.scriptPubKey, dest)) continue;
        owner_dest = dest;
        owner_value = txout.nValue;
        return true;
    }
    return false;
}

bool FindNFTOutputForDestination(const CTransaction& tx, const CTxDestination& owner_dest, CAmount& owner_value)
{
    for (const auto& txout : tx.vout) {
        if (txout.scriptPubKey.IsUnspendable()) continue;

        CTxDestination dest;
        if (!ExtractDestination(txout.scriptPubKey, dest)) continue;
        if (dest != owner_dest) continue;

        owner_value = txout.nValue;
        return true;
    }
    return false;
}

std::string NFTStatus(
    const CWallet& wallet,
    const CWalletTx& wtx)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (wallet.GetTxDepthInMainChain(wtx) > 0) return "confirmed";
    if (wtx.InMempool()) return "mempool";
    if (wtx.isAbandoned()) return "abandoned";
    if (wtx.isBlockConflicted()) return "conflicted";
    return "inactive";
}

UniValue WalletNFTEntry(
    const CWallet& wallet,
    const uint256& txid,
    const CWalletTx& wtx,
    const UNFT::UNFTData& data,
    const CTxDestination& owner_dest,
    const CAmount owner_value)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("txid", txid.GetHex());
    obj.pushKV("id", data.id);
    obj.pushKV("tick", data.tick);
    obj.pushKV("op", data.op);
    obj.pushKV("name", data.name);
    obj.pushKV("owner", EncodeDestination(owner_dest));
    obj.pushKV("amount", ValueFromAmount(owner_value));
    obj.pushKV("confirmations", std::max(wallet.GetTxDepthInMainChain(wtx), 0));
    obj.pushKV("status", NFTStatus(wallet, wtx));
    return obj;
}

bool MatchWalletNFT(const uint256& txid, const UNFT::UNFTData& data, const std::string& selector)
{
    if (txid.GetHex() == selector) return true;
    return data.id == selector;
}

struct NFTEvent {
    uint256 txid;
    // Non-owning pointer to a wallet transaction.
    // Must only be dereferenced while cs_wallet is held.
    const CWalletTx* wtx{nullptr};
    UNFT::UNFTData data;
    CTxDestination owner_dest;
    CAmount amount{0};
    int sort_height{std::numeric_limits<int>::max()};
    int64_t sort_order{0};
};

struct NFTMetadataFields {
    std::string description;
    std::string image;
    std::string mime;
    std::string collection;
    std::string creator;
    std::string attributes_json;
    std::string owner;
};

std::vector<NFTEvent> CollectNFTEvents(
    const CWallet& wallet,
    const std::optional<std::string>& selector)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<NFTEvent> events;
    for (const auto& [txid, wtx] : wallet.mapWallet) {
        if (!wtx.tx) continue;

        UNFT::UNFTData nft;
        if (!DecodeUNFTFromTx(*wtx.tx, nft)) continue;
        if (selector && !MatchWalletNFT(txid, nft, *selector)) continue;

        CTxDestination owner_dest;
        CAmount owner_value{0};
        if (!nft.owner.empty()) {
            owner_dest = DecodeDestination(nft.owner);
        }
        if (!IsValidDestination(owner_dest) && !FindPrimaryNFTOutput(wallet, *wtx.tx, owner_dest, owner_value)) continue;
        if (owner_value == 0) {
            if (IsValidDestination(owner_dest) && FindNFTOutputForDestination(*wtx.tx, owner_dest, owner_value)) {
                // owner payload is canonical; use matching destination output even if wallet classifies it as change
            } else if (!FindPrimaryNFTOutput(wallet, *wtx.tx, owner_dest, owner_value)) {
                continue;
            }
        }

        NFTEvent event;
        event.txid = txid;
        event.wtx = &wtx;
        event.data = nft;
        event.owner_dest = owner_dest;
        event.amount = owner_value;
        if (const auto* conf = wtx.state<TxStateConfirmed>()) {
            event.sort_height = conf->confirmed_block_height;
            event.sort_order = conf->position_in_block;
        } else {
            event.sort_height = std::numeric_limits<int>::max();
            event.sort_order = static_cast<int64_t>(wtx.nOrderPos != -1 ? wtx.nOrderPos : wtx.nTimeReceived);
        }
        events.push_back(std::move(event));
    }

    std::sort(events.begin(), events.end(), [](const NFTEvent& a, const NFTEvent& b) {
        return std::tie(a.sort_height, a.sort_order, a.txid) < std::tie(b.sort_height, b.sort_order, b.txid);
    });
    return events;
}

std::optional<NFTEvent> ResolveLatestNFTState(
    const CWallet& wallet,
    const std::string& selector)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    auto events = CollectNFTEvents(wallet, selector);
    if (events.empty()) return std::nullopt;
    return events.back();
}

std::string BuildNFTPayloadJson(const std::string& op, const std::string& nft_id, const std::string& name = "", const NFTMetadataFields& meta = {})
{
    UniValue payload_obj(UniValue::VOBJ);
    payload_obj.pushKV("p", "unf");
    payload_obj.pushKV("op", op);
    payload_obj.pushKV("tick", "UNFT");
    payload_obj.pushKV("id", nft_id);
    if (op != "mint" && !meta.owner.empty()) payload_obj.pushKV("owner", meta.owner);
    if (op == "mint") {
        if (!name.empty()) payload_obj.pushKV("name", name);
        if (!meta.description.empty()) payload_obj.pushKV("description", meta.description);
        if (!meta.image.empty()) payload_obj.pushKV("image", meta.image);
        if (!meta.mime.empty()) payload_obj.pushKV("mime", meta.mime);
        if (!meta.collection.empty()) payload_obj.pushKV("collection", meta.collection);
        if (!meta.creator.empty()) payload_obj.pushKV("creator", meta.creator);
        if (!meta.attributes_json.empty()) {
            UniValue attrs;
            if (!attrs.read(meta.attributes_json)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "metadata.attributes must be valid JSON");
            }
            payload_obj.pushKV("attributes", attrs);
        }
    }
    return payload_obj.write();
}

CScript BuildRelayableNFTScriptFromJson(const std::string& json_metadata)
{
    if (json_metadata.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "JSON metadata is required for compact minting");
    }
    UniValue root;
    if (!root.read(json_metadata) || !root.isObject()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "metadata must be a JSON object");
    }
    if (!root.exists("v") || !root["v"].isNum() || root["v"].getInt<int>() != 1 ||
        !root.exists("t") || !root["t"].isStr() || root["t"].get_str() != "m" ||
        !root.exists("s") || !root["s"].isStr() || root["s"].get_str() != "U1" ||
        !root.exists("id") || !root["id"].isStr() || root["id"].get_str().empty() ||
        !root.exists("c") || !root["c"].isStr() || root["c"].get_str().empty() ||
        !root.exists("m") || !root["m"].isStr() || root["m"].get_str().empty() ||
        !root.exists("h") || !root["h"].isStr() || root["h"].get_str().empty() ||
        !root.exists("a") || !root["a"].isStr() || root["a"].get_str().empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid compact UNFT-1 metadata");
    }
    const std::vector<std::string> allowed_keys{"v", "t", "s", "id", "c", "m", "h", "a"};
    for (const std::string& key : root.getKeys()) {
        if (std::find(allowed_keys.begin(), allowed_keys.end(), key) == allowed_keys.end()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Compact metadata contains unsupported keys");
        }
    }

    std::vector<unsigned char> payload;
    UNFT::AppendMagicAndVersion(payload, Params().GetConsensus());
    payload.insert(payload.end(), json_metadata.begin(), json_metadata.end());
    CScript nft_script = CScript() << OP_RETURN << payload;

    static constexpr unsigned int MAX_UNFT_OP_RETURN_SIZE{MAX_OP_RETURN_RELAY};
    if (nft_script.size() > MAX_UNFT_OP_RETURN_SIZE) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            strprintf("NFT payload too large for standard relay (%u bytes). Maximum allowed: %u bytes.", nft_script.size(), MAX_UNFT_OP_RETURN_SIZE));
    }
    return nft_script;
}

CScript BuildRelayableNFTScript(const std::string& op, const std::string& nft_id, const std::string& name = "", const NFTMetadataFields& meta = {})
{
    std::string json_metadata = BuildNFTPayloadJson(op, nft_id, name, meta);
    std::vector<unsigned char> payload;
    UNFT::AppendMagicAndVersion(payload, Params().GetConsensus());
    payload.insert(payload.end(), json_metadata.begin(), json_metadata.end());
    CScript nft_script = CScript() << OP_RETURN << payload;

    static constexpr unsigned int MAX_UNFT_OP_RETURN_SIZE{MAX_OP_RETURN_RELAY};
    UNFT::UNFTData active_payload;
    if (!UNFT::DecodeUNFTPayload(json_metadata, active_payload) || !UNFT::CheckUNFTBox(active_payload)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid internal UNFT payload");
    }
    if (nft_script.size() > MAX_UNFT_OP_RETURN_SIZE) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            strprintf("NFT payload too large for standard relay (%u bytes). Maximum allowed: %u bytes.", nft_script.size(), MAX_UNFT_OP_RETURN_SIZE));
    }
    return nft_script;
}

UniValue NFTStateEntry(
    const CWallet& wallet,
    const NFTEvent& event)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    UniValue obj = WalletNFTEntry(wallet, event.txid, *event.wtx, event.data, event.owner_dest, event.amount);
    if (!event.data.owner.empty()) obj.pushKV("owner_payload", event.data.owner);
    if (!event.data.description.empty()) obj.pushKV("description", event.data.description);
    if (!event.data.image.empty()) obj.pushKV("image", event.data.image);
    if (!event.data.mime.empty()) obj.pushKV("mime", event.data.mime);
    if (!event.data.collection.empty()) obj.pushKV("collection", event.data.collection);
    if (!event.data.creator.empty()) obj.pushKV("creator", event.data.creator);
    if (!event.data.attributes_json.empty()) {
        UniValue attrs;
        if (attrs.read(event.data.attributes_json)) obj.pushKV("attributes", attrs);
    }
    return obj;
}

} // namespace

RPCHelpMan createnft()
{
    return RPCHelpMan{
        "createnft",
        "\nCreates and issues an NFT on UNFTChain.\n"
        "The active workflow emits the UNFTBox schema supported by the current validator.\n"
        "Canonical syntax: createnft name recipient amount metadata.\n",
        {
            {"name", RPCArg::Type::STR, RPCArg::Optional::NO, "NFT name"},
            {"recipient", RPCArg::Type::STR, RPCArg::Optional::NO, "Recipient address for the NFT output"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Value in UNFT$"},
            {"metadata", RPCArg::Type::STR, RPCArg::Optional::NO, "Compact UNFT-1 JSON metadata"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "txid", "NFT transaction ID"},
            {RPCResult::Type::STR, "owner", "Owner address"},
            {RPCResult::Type::NUM, "value", "Value assigned to the NFT (in UNFT$)"},
            {RPCResult::Type::NUM, "fee", "Final transaction fee"},
            {RPCResult::Type::STR, "id", "NFT UNFTBox identifier"},
            {RPCResult::Type::STR, "schema", "Schema emitted by the payload"},
        }},
        RPCExamples{
            HelpExampleCli("createnft", "\"UtoshiGenesis\" recipientAddress 1.0 '{\"v\":1,\"t\":\"m\",\"s\":\"U1\",\"id\":\"UNFT_HASH\",\"c\":\"ut1...\",\"m\":\"CIDL:...\",\"h\":\"METADATA_HASH\",\"a\":\"ASSET_HASH\"}'")
        },
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet unavailable");
            if (request.params.size() != 4) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    "Usage: createnft \"name\" \"recipient\" amount \"metadata_json\"");
            }
            {
                LOCK(pwallet->cs_wallet);
                EnsureWalletIsUnlocked(*pwallet);
            }

            const std::string name = request.params[0].get_str();
            const size_t owner_index = 1;
            const size_t amount_index = 2;
            const size_t metadata_index = 3;

            const std::string owner_str = request.params[owner_index].get_str();
            const CTxDestination owner_dest = DecodeDestination(owner_str);
            if (!IsValidDestination(owner_dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid owner address");
            }

            const CAmount amount = request.params.size() > amount_index ? AmountFromValue(request.params[amount_index]) : 0;
            const std::string metadata_raw = request.params.size() > metadata_index ? request.params[metadata_index].get_str() : "";
            if (metadata_raw.empty()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Compact metadata is required to mint with createnft");
            }
            UniValue compact_metadata;
            if (!compact_metadata.read(metadata_raw) || !compact_metadata.isObject()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "metadata must be a JSON object");
            }
            std::string nft_id = compact_metadata.exists("id") && compact_metadata["id"].isStr()
                ? compact_metadata["id"].get_str()
                : "";
            if (nft_id.empty()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Compact metadata must include id");
            }
            CScript nft_script = BuildRelayableNFTScriptFromJson(metadata_raw);

            const std::string net = ChainTypeToString(gArgs.GetChainType());
            const unsigned int base_fee = DEFAULT_MIN_RELAY_TX_FEE;
            unsigned int chosen_fee = base_fee;
            CCoinControl coin_control;
            if (net == "regtest") chosen_fee = 20000;
            else if (net == "test") chosen_fee = 5000;
            else if (net == "main") chosen_fee = std::clamp(base_fee * 3, 1000u, 5000u);
            coin_control.m_feerate.emplace(CFeeRate(chosen_fee));

            const int op_return_vbytes = GetSerializeSize(CTxOut(0, nft_script)) + 1;
            const CAmount op_return_fee_reserve = coin_control.m_feerate->GetFee(op_return_vbytes);
            static constexpr CAmount SYMBOLIC_AMOUNT = 1;
            const CAmount requested_value = amount > 0 ? amount : 0;
            const CAmount owner_nominal_amount = amount > 0 ? amount : SYMBOLIC_AMOUNT;

            std::vector<CRecipient> recipients;
            recipients.push_back({owner_dest, owner_nominal_amount + op_return_fee_reserve, false});

            if (amount > 0) {
                const std::string treasury_addr_str = gArgs.GetArg("-nft.treasuryaddress", "");
                if (treasury_addr_str.empty()) {
                    LogPrintf("[UNFT][NFTMint] No treasury configured. %s receives 100%% of the value (%s), reserve_fee=%s\n",
                              EncodeDestination(owner_dest), FormatMoney(amount), FormatMoney(op_return_fee_reserve));
                } else {
                    const CTxDestination treasury_dest = DecodeDestination(treasury_addr_str);
                    if (!IsValidDestination(treasury_dest)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid treasury address");
                    }
                    const CAmount treasury_fee = amount / 100;
                    const CAmount owner_amount = amount - treasury_fee;
                    recipients[0].nAmount = owner_amount + op_return_fee_reserve;
                    recipients.push_back({treasury_dest, treasury_fee, false});
                }
            }

            CMutableTransaction mtx;
            auto fund_res = wallet::FundTransaction(*pwallet, mtx, recipients, std::nullopt, false, coin_control);
            if (!fund_res) {
                throw JSONRPCError(RPC_WALLET_ERROR, strprintf("FundTransaction failed: %s", util::ErrorString(fund_res).original));
            }

            CMutableTransaction funded_tx(*fund_res->tx);
            unsigned int owner_output_index = 0;
            if (fund_res->change_pos && *fund_res->change_pos <= owner_output_index) ++owner_output_index;
            if (owner_output_index >= funded_tx.vout.size() || funded_tx.vout[owner_output_index].nValue < op_return_fee_reserve) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Insufficient funds to reserve the NFT payload fee");
            }
            funded_tx.vout[owner_output_index].nValue -= op_return_fee_reserve;
            funded_tx.vout.push_back(CTxOut(0, nft_script));

            {
                LOCK(pwallet->cs_wallet);
                if (!pwallet->SignTransaction(funded_tx)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Could not sign the NFT transaction");
                }
            }

            const CTransactionRef tx_ref = MakeTransactionRef(funded_tx);
            pwallet->CommitTransaction(tx_ref, {}, {});
            if (!pwallet->chain().isInMempool(tx_ref->GetHash())) {
                throw JSONRPCError(RPC_WALLET_ERROR, "NFT transaction created but rejected by the mempool. See debug.log for the policy rejection reason.");
            }

            const CAmount actual_fee = fund_res->fee + op_return_fee_reserve;
            UniValue result(UniValue::VOBJ);
            result.pushKV("txid", tx_ref->GetHash().GetHex());
            result.pushKV("owner", owner_str);
            result.pushKV("value", ValueFromAmount(requested_value));
            result.pushKV("fee", ValueFromAmount(actual_fee));
            result.pushKV("id", nft_id);
            result.pushKV("schema", "unf/mint-v1");
            return result;
        }
    };
}

RPCHelpMan transfernft()
{
    return RPCHelpMan{
        "transfernft",
        "\nTransfers a wallet-owned NFT to a new address.\n"
        "The main output value is recorded as the transfer price in the NFT history.\n",
        {
            {"selector", RPCArg::Type::STR, RPCArg::Optional::NO, "NFT transaction ID or UNFT identifier"},
            {"owner", RPCArg::Type::STR, RPCArg::Optional::NO, "New owner address"},
            {"price", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Value recorded for the transfer. Defaults to the current value."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "txid", "Transfer transaction ID"},
            {RPCResult::Type::STR, "id", "NFT UNFTBox identifier"},
            {RPCResult::Type::STR, "owner", "New owner address"},
            {RPCResult::Type::NUM, "price", "Value recorded in the transfer"},
            {RPCResult::Type::STR, "schema", "Schema emitted by the payload"},
        }},
        RPCExamples{HelpExampleCli("transfernft", "\"c617c572f38abbbc\" \"ut1q...\" 2.5")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet unavailable");
            {
                LOCK(pwallet->cs_wallet);
                EnsureWalletIsUnlocked(*pwallet);
            }

            const std::string selector = request.params[0].get_str();
            const std::string new_owner_str = request.params[1].get_str();
            const CTxDestination new_owner_dest = DecodeDestination(new_owner_str);
            if (!IsValidDestination(new_owner_dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid new owner address");
            }

            std::optional<NFTEvent> latest;
            {
                LOCK(pwallet->cs_wallet);

                latest = ResolveLatestNFTState(*pwallet, selector);

                if (!latest) {
                    throw JSONRPCError(
                        RPC_WALLET_ERROR,
                        "NFT not found in the wallet");
                }

                if (!(pwallet->IsMine(latest->owner_dest) & ISMINE_SPENDABLE)) {
                    throw JSONRPCError(
                        RPC_WALLET_ERROR,
                        "The active wallet does not currently own the NFT");
                }
            }

            const CAmount transfer_value = request.params.size() > 2 ? AmountFromValue(request.params[2]) : latest->amount;
            if (transfer_value <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "The transfer value must be positive");

            NFTMetadataFields metadata;
            metadata.owner = new_owner_str;
            const CScript nft_script = BuildRelayableNFTScript("transfer", latest->data.id, "", metadata);
            const std::string net = ChainTypeToString(gArgs.GetChainType());
            unsigned int chosen_fee = DEFAULT_MIN_RELAY_TX_FEE;
            CCoinControl coin_control;
            if (net == "regtest") chosen_fee = 20000;
            else if (net == "test") chosen_fee = 5000;
            else if (net == "main") chosen_fee = std::clamp(DEFAULT_MIN_RELAY_TX_FEE * 3, 1000u, 5000u);
            coin_control.m_feerate.emplace(CFeeRate(chosen_fee));

            const int op_return_vbytes = GetSerializeSize(CTxOut(0, nft_script)) + 1;
            const CAmount op_return_fee_reserve = coin_control.m_feerate->GetFee(op_return_vbytes);
            std::vector<CRecipient> recipients;
            recipients.push_back({new_owner_dest, transfer_value + op_return_fee_reserve, false});

            CMutableTransaction mtx;
            auto fund_res = wallet::FundTransaction(*pwallet, mtx, recipients, std::nullopt, false, coin_control);
            if (!fund_res) {
                throw JSONRPCError(RPC_WALLET_ERROR, strprintf("FundTransaction failed: %s", util::ErrorString(fund_res).original));
            }

            CMutableTransaction funded_tx(*fund_res->tx);
            unsigned int owner_output_index = 0;
            if (fund_res->change_pos && *fund_res->change_pos <= owner_output_index) ++owner_output_index;
            if (owner_output_index >= funded_tx.vout.size() || funded_tx.vout[owner_output_index].nValue < op_return_fee_reserve) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Insufficient funds to reserve the NFT payload fee");
            }
            funded_tx.vout[owner_output_index].nValue -= op_return_fee_reserve;
            funded_tx.vout.push_back(CTxOut(0, nft_script));

            {
                LOCK(pwallet->cs_wallet);
                if (!pwallet->SignTransaction(funded_tx)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Could not sign the NFT transaction");
                }
            }

            const CTransactionRef tx_ref = MakeTransactionRef(funded_tx);
            pwallet->CommitTransaction(tx_ref, {}, {});
            if (!pwallet->chain().isInMempool(tx_ref->GetHash())) {
                throw JSONRPCError(RPC_WALLET_ERROR, "NFT transfer created but rejected by the mempool. See debug.log for the policy rejection reason.");
            }

            UniValue result(UniValue::VOBJ);
            result.pushKV("txid", tx_ref->GetHash().GetHex());
            result.pushKV("id", latest->data.id);
            result.pushKV("owner", new_owner_str);
            result.pushKV("price", ValueFromAmount(transfer_value));
            result.pushKV("schema", "unf/transfer-v1");
            return result;
        }
    };
}

RPCHelpMan getwalletnft()
{
    return RPCHelpMan{
        "getwalletnft",
        "\nLooks up an NFT recognized by the active wallet by transaction ID or UNFT identifier.\n",
        {{"selector", RPCArg::Type::STR, RPCArg::Optional::NO, "NFT transaction ID or UNFT identifier"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "txid", "NFT transaction"},
            {RPCResult::Type::STR, "id", "UNFTBox identifier"},
            {RPCResult::Type::STR, "tick", "UNFT ticker"},
            {RPCResult::Type::STR, "op", "Operation"},
            {RPCResult::Type::STR, "name", "NFT name if available on-chain"},
            {RPCResult::Type::STR, "owner", "Wallet-owned address associated with the NFT"},
            {RPCResult::Type::NUM, "amount", "Nominal value held in the NFT output"},
            {RPCResult::Type::NUM, "confirmations", "Confirmations"},
            {RPCResult::Type::STR, "status", "confirmed, mempool, inactive, conflicted or abandoned"},
        }},
        RPCExamples{HelpExampleCli("getwalletnft", "\"c617c572f38abbbc\"")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet unavailable");
            LOCK(pwallet->cs_wallet);
            auto latest = ResolveLatestNFTState(*pwallet, request.params[0].get_str());
            if (!latest) throw JSONRPCError(RPC_WALLET_ERROR, "NFT not found in the wallet");
            if (!(pwallet->IsMine(latest->owner_dest) & ISMINE_SPENDABLE)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "The active wallet does not currently own the NFT");
            }
            return NFTStateEntry(*pwallet, *latest);
        }
    };
}

RPCHelpMan getnftstate()
{
    return RPCHelpMan{
        "getnftstate",
        "\nReturns the NFT state observed by the wallet from the latest event for the given ID.\n",
        {{"selector", RPCArg::Type::STR, RPCArg::Optional::NO, "NFT transaction ID or UNFT identifier"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "txid", "Last known NFT transaction"},
            {RPCResult::Type::STR, "id", "UNFTBox identifier"},
            {RPCResult::Type::STR, "tick", "UNFT ticker"},
            {RPCResult::Type::STR, "op", "Latest observed operation"},
            {RPCResult::Type::STR, "name", "Original name if available"},
            {RPCResult::Type::STR, "owner", "Current observed owner"},
            {RPCResult::Type::NUM, "amount", "Current observed value"},
            {RPCResult::Type::NUM, "confirmations", "Confirmations"},
            {RPCResult::Type::STR, "status", "confirmed, mempool, inactive, conflicted or abandoned"},
        }},
        RPCExamples{HelpExampleCli("getnftstate", "\"c617c572f38abbbc\"")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet unavailable");
            LOCK(pwallet->cs_wallet);
            auto latest = ResolveLatestNFTState(*pwallet, request.params[0].get_str());
            if (!latest) throw JSONRPCError(RPC_WALLET_ERROR, "NFT not found in the wallet");
            return NFTStateEntry(*pwallet, *latest);
        }
    };
}

RPCHelpMan getnfthistory()
{
    return RPCHelpMan{
        "getnfthistory",
        "\nReturns the NFT history observed by the wallet, in block or local order.\n"
        "The historical price comes from the main output value of each mint or transfer transaction.\n",
        {{"selector", RPCArg::Type::STR, RPCArg::Optional::NO, "NFT transaction ID or UNFT identifier"}},
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "txid", "Event transaction"},
                {RPCResult::Type::STR, "id", "UNFTBox identifier"},
                {RPCResult::Type::STR, "op", "Observed operation"},
                {RPCResult::Type::STR, "owner", "Owner associated with the event"},
                {RPCResult::Type::NUM, "amount", "Value observed in the event"},
                {RPCResult::Type::NUM, "confirmations", "Confirmations"},
                {RPCResult::Type::STR, "status", "Event status"},
            }}
        }},
        RPCExamples{HelpExampleCli("getnfthistory", "\"c617c572f38abbbc\"")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet unavailable");
            LOCK(pwallet->cs_wallet);
            auto events = CollectNFTEvents(*pwallet, request.params[0].get_str());
            if (events.empty()) throw JSONRPCError(RPC_WALLET_ERROR, "NFT not found in the wallet");

            UniValue result(UniValue::VARR);
            for (const auto& event : events) {
                result.push_back(NFTStateEntry(*pwallet, event));
            }
            return result;
        }
    };
}

RPCHelpMan listwalletnfts()
{
    return RPCHelpMan{
        "listwalletnfts",
        "\nLists NFTs recognized as belonging to the active wallet.\n"
        "The current rule requires a UNFT payload and a spendable wallet output other than change.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "txid", "NFT transaction"},
                {RPCResult::Type::STR, "id", "UNFTBox identifier"},
                {RPCResult::Type::STR, "tick", "UNFT ticker"},
                {RPCResult::Type::STR, "op", "Operation"},
                {RPCResult::Type::STR, "name", "NFT name if available on-chain"},
                {RPCResult::Type::STR, "owner", "Wallet-owned address associated with the NFT"},
                {RPCResult::Type::NUM, "amount", "Nominal value held in the NFT output"},
                {RPCResult::Type::NUM, "confirmations", "Confirmations"},
                {RPCResult::Type::STR, "status", "confirmed, mempool, inactive, conflicted or abandoned"},
            }}
        }},
        RPCExamples{HelpExampleCli("listwalletnfts", "")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet unavailable");

            UniValue result(UniValue::VARR);
            LOCK(pwallet->cs_wallet);
            std::map<std::string, NFTEvent> latest_by_id;
            for (const auto& event : CollectNFTEvents(*pwallet, std::nullopt)) {
                latest_by_id[event.data.id] = event;
            }
            for (const auto& [id, event] : latest_by_id) {
                if (!(pwallet->IsMine(event.owner_dest) & ISMINE_SPENDABLE)) continue;
                result.push_back(NFTStateEntry(*pwallet, event));
            }
            return result;
        }
    };
}

RPCHelpMan getnftstatev2()
{
    return RPCHelpMan{
        "getnftstatev2",
        "Returns the consensus-backed NFT v2 state. This does not infer ownership from wallet transactions.\n",
        {{"nft_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte NFT identifier"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "nft_id", "NFT identifier"},
            {RPCResult::Type::STR_HEX, "issuer_key", "Issuer x-only public key"},
            {RPCResult::Type::STR_HEX, "owner_key", "Current owner x-only public key"},
            {RPCResult::Type::NUM, "sequence", "Validated state sequence"},
            {RPCResult::Type::STR_HEX, "last_event_txid", "Validated previous event transaction"},
            {RPCResult::Type::STR_HEX, "metadata_hash", "Mint metadata commitment"},
            {RPCResult::Type::BOOL, "burned", "Whether the NFT has been burned"},
        }},
        RPCExamples{HelpExampleCli("getnftstatev2", "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const UNFT::Key32 id = ParseKey32(request.params[0], "nft_id");
            UNFT::NFTState state;
            if (!g_chainman) throw JSONRPCError(RPC_INTERNAL_ERROR, "Chainstate is not initialized");
            ChainstateManager& chainman = *g_chainman;
            {
                LOCK(cs_main);
                if (!chainman.ActiveChainstate().GetNFTState(id, state)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "NFT v2 state not found");
                }
            }
            UniValue result(UniValue::VOBJ);
            result.pushKV("nft_id", Key32Hex(id));
            result.pushKV("issuer_key", Key32Hex(state.issuer_key));
            result.pushKV("owner_key", Key32Hex(state.owner_key));
            result.pushKV("sequence", state.sequence);
            result.pushKV("last_event_txid", TxidHex(state.last_event_txid));
            result.pushKV("metadata_hash", Key32Hex(state.metadata_hash));
            result.pushKV("burned", state.burned);
            return result;
        }
    };
}

RPCHelpMan createnftv2()
{
    return RPCHelpMan{
        "createnftv2",
        "Creates and authorizes an OP_RETURN-only NFT v2 mint in a prepared transaction.\n"
        "The selected output must be a zero-value placeholder. Monetary inputs and outputs remain ordinary UNFT UTXOs.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Prepared transaction"},
            {"event_output", RPCArg::Type::NUM, RPCArg::Optional::NO, "Zero-value placeholder output index"},
            {"issuer_address", RPCArg::Type::STR, RPCArg::Optional::NO, "Unlocked wallet address authorizing issuance"},
            {"owner_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Initial owner x-only public key"},
            {"metadata_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte metadata commitment"},
            {"nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unique nonzero 32-byte issuance nonce"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Authorized transaction and NFT identity", {
            {RPCResult::Type::STR_HEX, "hex", "Transaction with NFT event installed"},
            {RPCResult::Type::STR_HEX, "txid", "Unsigned-input transaction id; changes if input scripts change"},
            {RPCResult::Type::STR_HEX, "nft_id", "Derived NFT identity"},
            {RPCResult::Type::NUM, "sequence", "State sequence (zero for mint)"},
            {RPCResult::Type::STR_HEX, "owner_key", "Initial owner key"},
            {RPCResult::Type::STR_HEX, "authorization_hash", "BIP340 authorization digest"},
            {RPCResult::Type::STR_HEX, "transaction_commitment", "Commitment to monetary terms"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet not available");
            const uint32_t event_output = request.params[1].getInt<uint32_t>();
            CMutableTransaction tx = DecodeNFTDraft(request.params[0], event_output);
            UNFT::StateEvent event;
            event.operation = UNFT::EventOperation::MINT;
            std::copy(Params().GetConsensus().hashGenesisBlock.begin(), Params().GetConsensus().hashGenesisBlock.end(), event.network_genesis.begin());
            event.next_owner_key = ParseXOnlyKey(request.params[3], "owner_key");
            event.metadata_hash = ParseKey32(request.params[4], "metadata_hash");
            event.nonce = ParseKey32(request.params[5], "nonce");
            if (IsZeroKey32(event.metadata_hash) || IsZeroKey32(event.nonce)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "metadata_hash and nonce must be nonzero");
            }
            CKey issuer;
            {
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                issuer = WalletKeyForAddress(*wallet, request.params[2].get_str());
            }
            event.issuer_key = XOnlyKey(issuer);
            event.nft_id = UNFT::DeriveNFTID(event);
            InstallNFTEvent(tx, event_output, event, issuer);
            return NFTV2Result(tx, event);
        }
    };
}

RPCHelpMan transfernftv2()
{
    return RPCHelpMan{
        "transfernftv2",
        "Creates and authorizes a free NFT v2 transfer from the current consensus state.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Prepared transaction"},
            {"event_output", RPCArg::Type::NUM, RPCArg::Optional::NO, "Zero-value placeholder output index"},
            {"nft_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "NFT identifier"},
            {"owner_address", RPCArg::Type::STR, RPCArg::Optional::NO, "Unlocked wallet address holding the owner key"},
            {"next_owner_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Recipient x-only public key"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Authorized transaction", {
            {RPCResult::Type::STR_HEX, "hex", "Transaction with NFT event installed"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction id before any later input signing"},
            {RPCResult::Type::STR_HEX, "nft_id", "NFT identity"},
            {RPCResult::Type::NUM, "sequence", "Next state sequence"},
            {RPCResult::Type::STR_HEX, "owner_key", "Recipient owner key"},
            {RPCResult::Type::STR_HEX, "authorization_hash", "BIP340 authorization digest"},
            {RPCResult::Type::STR_HEX, "transaction_commitment", "Commitment to transaction terms"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet not available");
            const uint32_t event_output = request.params[1].getInt<uint32_t>();
            CMutableTransaction tx = DecodeNFTDraft(request.params[0], event_output);
            const UNFT::Key32 id = ParseKey32(request.params[2], "nft_id");
            UNFT::NFTState state;
            if (!g_chainman) throw JSONRPCError(RPC_INTERNAL_ERROR, "Chainstate is not initialized");
            ChainstateManager& chainman = *g_chainman;
            {
                LOCK(cs_main);
                if (!chainman.ActiveChainstate().GetNFTState(id, state) || state.burned) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Active NFT v2 state not found");
                }
            }
            CKey owner;
            {
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                owner = WalletKeyForAddress(*wallet, request.params[3].get_str());
            }
            if (XOnlyKey(owner) != state.owner_key) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Selected wallet key is not the current NFT owner");
            }
            UNFT::StateEvent event;
            event.operation = UNFT::EventOperation::TRANSFER;
            std::copy(Params().GetConsensus().hashGenesisBlock.begin(), Params().GetConsensus().hashGenesisBlock.end(), event.network_genesis.begin());
            event.nft_id = id;
            event.sequence = state.sequence + 1;
            event.previous_txid = state.last_event_txid;
            event.issuer_key = state.issuer_key;
            event.owner_key = state.owner_key;
            event.next_owner_key = ParseXOnlyKey(request.params[4], "next_owner_key");
            InstallNFTEvent(tx, event_output, event, owner);
            return NFTV2Result(tx, event);
        }
    };
}

RPCHelpMan salenftv2()
{
    return RPCHelpMan{
        "salenftv2",
        "Creates the seller's independent authorization for an atomic NFT v2 sale.\n"
        "The prepared transaction must already contain the exact UNFT payment to the seller.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Buyer-funded transaction with a zero-value event placeholder"},
            {"event_output", RPCArg::Type::NUM, RPCArg::Optional::NO, "Zero-value placeholder output index"},
            {"nft_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "NFT identifier"},
            {"owner_address", RPCArg::Type::STR, RPCArg::Optional::NO, "Seller wallet address holding the NFT owner key"},
            {"buyer_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Buyer x-only public key"},
            {"price", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Exact UNFT price paid to the seller output"},
            {"seller_output", RPCArg::Type::NUM, RPCArg::Optional::NO, "Index of the seller payment output"},
            {"expiry_height", RPCArg::Type::NUM, RPCArg::Optional::NO, "Last block height accepting the authorization"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "Seller-authorized atomic transaction", {
            {RPCResult::Type::STR_HEX, "hex", "Transaction with SALE event installed"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction id before any later input signing"},
            {RPCResult::Type::STR_HEX, "nft_id", "NFT identity"},
            {RPCResult::Type::NUM, "sequence", "Next state sequence"},
            {RPCResult::Type::STR_HEX, "owner_key", "Buyer owner key"},
            {RPCResult::Type::STR_HEX, "authorization_hash", "Seller BIP340 authorization digest"},
            {RPCResult::Type::STR_HEX, "transaction_commitment", "Commitment to payment and transaction terms"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet not available");
            const uint32_t event_output = request.params[1].getInt<uint32_t>();
            CMutableTransaction tx = DecodeNFTDraft(request.params[0], event_output);
            const UNFT::Key32 id = ParseKey32(request.params[2], "nft_id");
            const CAmount price = AmountFromValue(request.params[5]);
            const uint32_t seller_output = request.params[6].getInt<uint32_t>();
            const uint32_t expiry_height = request.params[7].getInt<uint32_t>();
            if (price <= 0 || seller_output >= tx.vout.size() || seller_output == event_output ||
                tx.vout[seller_output].nValue != price) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "seller_output must pay exactly the positive sale price");
            }

            UNFT::NFTState state;
            if (!g_chainman) throw JSONRPCError(RPC_INTERNAL_ERROR, "Chainstate is not initialized");
            ChainstateManager& chainman = *g_chainman;
            {
                LOCK(cs_main);
                if (!chainman.ActiveChainstate().GetNFTState(id, state) || state.burned) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Active NFT v2 state not found");
                }
                if (expiry_height <= static_cast<uint32_t>(chainman.ActiveChain().Height())) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "expiry_height must be above the active chain height");
                }
            }

            CKey seller;
            {
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                seller = WalletKeyForAddress(*wallet, request.params[3].get_str());
            }
            if (XOnlyKey(seller) != state.owner_key) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Selected wallet key is not the current NFT owner");
            }

            UNFT::StateEvent event;
            event.operation = UNFT::EventOperation::SALE;
            std::copy(Params().GetConsensus().hashGenesisBlock.begin(), Params().GetConsensus().hashGenesisBlock.end(), event.network_genesis.begin());
            event.nft_id = id;
            event.sequence = state.sequence + 1;
            event.previous_txid = state.last_event_txid;
            event.issuer_key = state.issuer_key;
            event.owner_key = state.owner_key;
            event.next_owner_key = ParseXOnlyKey(request.params[4], "buyer_key");
            event.price_atoms = static_cast<uint64_t>(price);
            event.seller_output = seller_output;
            event.expiry_height = expiry_height;
            const CScript& seller_script = tx.vout[seller_output].scriptPubKey;
            CSHA256().Write(seller_script.data(), seller_script.size()).Finalize(event.seller_script_hash.data());
            InstallNFTEvent(tx, event_output, event, seller);
            return NFTV2Result(tx, event);
        }
    };
}

static const CRPCCommand commands[] = {
    {CRPCCommand("nft", createnft)},
    {CRPCCommand("nft", transfernft)},
    {CRPCCommand("nft", getwalletnft)},
    {CRPCCommand("nft", getnftstate)},
    {CRPCCommand("nft", getnfthistory)},
    {CRPCCommand("nft", listwalletnfts)},
    {CRPCCommand("nft", getnftstatev2)},
    {CRPCCommand("nft", createnftv2)},
    {CRPCCommand("nft", transfernftv2)},
    {CRPCCommand("nft", salenftv2)},
};

Span<const CRPCCommand> GetWalletNFTCommands()
{
    return commands;
}
