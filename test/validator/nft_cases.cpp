#include <boost/test/unit_test.hpp>

#include <chainparams.h>
#include <consensus/merkle.h>
#include <key.h>
#include <crypto/sha256.h>
#include <nft/state.h>
#include <nft/state_db.h>
#include <nft/unft_protocol.h>
#include <pow.h>
#include <pubkey.h>
#include <script/script.h>
#include <common/args.h>
#include <validation.h>

#include <algorithm>
#include <limits>

struct ValidatorNftSetup {
    ECC_Context ecc;
    ArgsManager args;
};

BOOST_FIXTURE_TEST_SUITE(nft_state_tests, ValidatorNftSetup)

namespace {

UNFT::Key32 Filled(unsigned char value)
{
    UNFT::Key32 out;
    out.fill(value);
    return out;
}

UNFT::Key32 PublicKey(const CKey& key)
{
    UNFT::Key32 out;
    const XOnlyPubKey pubkey{key.GetPubKey()};
    std::copy(pubkey.begin(), pubkey.end(), out.begin());
    return out;
}

void Sign(UNFT::StateEvent& event, const CKey& key)
{
    uint256 aux;
    aux.SetNull();
    BOOST_REQUIRE(key.SignSchnorr(UNFT::AuthorizationHash(event), event.authorization, nullptr, aux));
}

void SetKey(CKey& key, unsigned char value)
{
    std::array<unsigned char, 32> secret{};
    secret.back() = value;
    key.Set(secret.begin(), secret.end(), true);
    BOOST_REQUIRE(key.IsValid());
}

UNFT::StateEvent Mint(CKey& issuer, CKey& owner)
{
    SetKey(issuer, 1);
    SetKey(owner, 2);
    UNFT::StateEvent event;
    event.operation = UNFT::EventOperation::MINT;
    event.network_genesis = Filled(1);
    event.issuer_key = PublicKey(issuer);
    event.next_owner_key = PublicKey(owner);
    event.nonce = Filled(2);
    event.metadata_hash = Filled(3);
    event.transaction_commitment = Filled(4);
    event.nft_id = UNFT::DeriveNFTID(event);
    Sign(event, issuer);
    return event;
}

} // namespace

BOOST_AUTO_TEST_CASE(canonical_tlv_round_trip)
{
    CKey issuer, owner;
    const auto event = Mint(issuer, owner);
    const auto encoded = UNFT::EncodeStateEvent(event);
    UNFT::StateEvent decoded;
    std::string error;
    BOOST_REQUIRE(UNFT::DecodeStateEvent(encoded, decoded, error));
    BOOST_CHECK(decoded.nft_id == event.nft_id);
    BOOST_CHECK(decoded.authorization == event.authorization);

    auto noncanonical = encoded;
    noncanonical.insert(noncanonical.begin(), {1, 0, 1, 2});
    BOOST_CHECK(!UNFT::DecodeStateEvent(noncanonical, decoded, error));
}

BOOST_AUTO_TEST_CASE(consensus_activation_profiles_are_explicit)
{
    const auto main = CreateChainParams(args, ChainType::MAIN);
    const auto testnet = CreateChainParams(args, ChainType::TESTNET4);
    const auto regtest = CreateChainParams(args, ChainType::REGTEST);

    BOOST_CHECK_EQUAL(main->GetConsensus().nft_state_v2_height, 20423);
    BOOST_CHECK_EQUAL(testnet->GetConsensus().nft_state_v2_height, 11955);
    BOOST_CHECK_EQUAL(regtest->GetConsensus().nft_state_v2_height, 1);
}

BOOST_AUTO_TEST_CASE(continuity_rejects_duplicate_and_competing_transfer)
{
    CKey issuer, seller, buyer, attacker;
    auto mint = Mint(issuer, seller);
    SetKey(buyer, 3);
    SetKey(attacker, 4);
    UNFT::StateView state;
    std::string error;
    const auto mint_txid = Filled(10);
    BOOST_REQUIRE(state.ValidateAndApply(mint, mint_txid, error));
    BOOST_CHECK(!state.ValidateAndApply(mint, Filled(11), error));

    UNFT::StateEvent transfer;
    transfer.operation = UNFT::EventOperation::TRANSFER;
    transfer.network_genesis = mint.network_genesis;
    transfer.nft_id = mint.nft_id;
    transfer.sequence = 1;
    transfer.previous_txid = mint_txid;
    transfer.issuer_key = mint.issuer_key;
    transfer.owner_key = PublicKey(seller);
    transfer.next_owner_key = PublicKey(buyer);
    transfer.transaction_commitment = Filled(12);
    Sign(transfer, seller);
    BOOST_REQUIRE(state.ValidateAndApply(transfer, Filled(13), error));

    auto competitor = transfer;
    competitor.next_owner_key = PublicKey(attacker);
    competitor.transaction_commitment = Filled(14);
    Sign(competitor, seller);
    BOOST_CHECK(!state.ValidateAndApply(competitor, Filled(15), error));
}

BOOST_AUTO_TEST_CASE(rejects_wrong_signature_and_invalid_sale_terms)
{
    CKey issuer, seller, buyer, attacker;
    auto mint = Mint(issuer, seller);
    SetKey(buyer, 3);
    SetKey(attacker, 4);
    UNFT::StateView state;
    std::string error;
    const auto mint_txid = Filled(20);
    BOOST_REQUIRE(state.ValidateAndApply(mint, mint_txid, error));

    UNFT::StateEvent sale;
    sale.operation = UNFT::EventOperation::SALE;
    sale.network_genesis = mint.network_genesis;
    sale.nft_id = mint.nft_id;
    sale.sequence = 1;
    sale.previous_txid = mint_txid;
    sale.issuer_key = mint.issuer_key;
    sale.owner_key = PublicKey(seller);
    sale.next_owner_key = PublicKey(buyer);
    sale.price_atoms = 50'000'000;
    sale.seller_script_hash = Filled(21);
    sale.transaction_commitment = Filled(22);
    Sign(sale, attacker);
    BOOST_CHECK(!state.ValidateAndApply(sale, Filled(23), error));

    Sign(sale, seller);
    sale.price_atoms = 0;
    Sign(sale, seller);
    BOOST_CHECK(!state.ValidateAndApply(sale, Filled(24), error));
}

BOOST_AUTO_TEST_CASE(sale_binds_transaction_and_exact_payment)
{
    CKey issuer, seller, buyer;
    auto mint = Mint(issuer, seller);
    SetKey(buyer, 3);
    UNFT::StateEvent sale;
    sale.operation = UNFT::EventOperation::SALE;
    sale.network_genesis = mint.network_genesis;
    sale.nft_id = mint.nft_id;
    sale.sequence = 1;
    sale.previous_txid = Filled(30);
    sale.issuer_key = mint.issuer_key;
    sale.owner_key = PublicKey(seller);
    sale.next_owner_key = PublicKey(buyer);
    sale.price_atoms = 25'000'000;
    sale.seller_output = 0;

    CMutableTransaction mutable_tx;
    mutable_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    const CScript seller_script = CScript() << OP_1 << Filled(31);
    mutable_tx.vout.emplace_back(sale.price_atoms, seller_script);
    mutable_tx.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0});
    CSHA256().Write(seller_script.data(), seller_script.size()).Finalize(sale.seller_script_hash.data());
    sale.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{mutable_tx}, 1, sale);
    Sign(sale, seller);

    Consensus::Params params;
    std::vector<unsigned char> payload;
    UNFT::AppendMagicAndVersion(payload, params);
    const auto body = UNFT::EncodeStateEvent(sale);
    payload.insert(payload.end(), body.begin(), body.end());
    mutable_tx.vout[1].scriptPubKey = CScript() << OP_RETURN << payload;
    const CTransaction transaction{mutable_tx};

    UNFT::StateEvent decoded;
    uint32_t event_output{0};
    std::string error;
    BOOST_REQUIRE(UNFT::ExtractStateEvent(transaction, params, decoded, event_output, error));
    BOOST_CHECK_EQUAL(event_output, 1U);
    BOOST_REQUIRE(UNFT::ValidateTransactionBinding(transaction, event_output, decoded, sale.network_genesis, 100, error));

    auto changed = mutable_tx;
    changed.vout[0].nValue -= 1;
    BOOST_CHECK(!UNFT::ValidateTransactionBinding(CTransaction{changed}, event_output, decoded, sale.network_genesis, 100, error));
}

BOOST_AUTO_TEST_CASE(block_undo_restores_state_and_failed_block_is_atomic)
{
    CKey issuer, seller, buyer;
    auto mint = Mint(issuer, seller);
    SetKey(buyer, 3);
    UNFT::StateEvent transfer;
    transfer.operation = UNFT::EventOperation::TRANSFER;
    transfer.network_genesis = mint.network_genesis;
    transfer.nft_id = mint.nft_id;
    transfer.sequence = 1;
    transfer.previous_txid = Filled(40);
    transfer.issuer_key = mint.issuer_key;
    transfer.owner_key = PublicKey(seller);
    transfer.next_owner_key = PublicKey(buyer);
    transfer.transaction_commitment = Filled(41);
    Sign(transfer, seller);

    UNFT::StateView state;
    UNFT::BlockStateUndo undo;
    std::string error;
    BOOST_REQUIRE(state.ValidateAndApplyBlock({{mint, Filled(40)}, {transfer, Filled(42)}}, undo, error));
    BOOST_REQUIRE(state.Get(mint.nft_id));
    BOOST_CHECK(state.Get(mint.nft_id)->owner_key == PublicKey(buyer));
    BOOST_REQUIRE(state.DisconnectBlock(undo, error));
    BOOST_CHECK_EQUAL(state.Size(), 0U);

    auto invalid = transfer;
    invalid.sequence = 9;
    Sign(invalid, seller);
    BOOST_CHECK(!state.ValidateAndApplyBlock({{mint, Filled(40)}, {invalid, Filled(43)}}, undo, error));
    BOOST_CHECK_EQUAL(state.Size(), 0U);
}

BOOST_AUTO_TEST_CASE(leveldb_commit_and_disconnect_are_atomic)
{
    CKey issuer, owner;
    auto mint = nft_state_tests::Mint(issuer, owner);
    UNFT::StateView state;
    UNFT::BlockStateUndo undo;
    std::string error;
    const auto event_txid = Filled(50);
    BOOST_REQUIRE(state.ValidateAndApplyBlock({{mint, event_txid}}, undo, error));
    const auto* current = state.Get(mint.nft_id);
    BOOST_REQUIRE(current);

    UNFT::StateDB db({
        .path = fs::temp_directory_path() / "nft_state_db",
        .cache_bytes = 1 << 20,
        .memory_only = true,
        .wipe_data = false,
        .obfuscate = true,
    });
    const uint256 block_hash{Filled(51)};
    BOOST_REQUIRE(db.CommitBlock(block_hash, uint256{}, {{mint.nft_id, *current}}, undo));
    BOOST_CHECK(db.BestBlock() == block_hash);
    BOOST_REQUIRE(db.ReadState(mint.nft_id));
    BOOST_CHECK(!db.CommitBlock(uint256{Filled(52)}, uint256{}, {{mint.nft_id, *current}}, undo));

    BOOST_REQUIRE(db.DisconnectBlock(block_hash));
    BOOST_CHECK(db.BestBlock().IsNull());
    BOOST_CHECK(!db.ReadState(mint.nft_id));
}

BOOST_AUTO_TEST_CASE(prepare_block_extracts_validates_and_rejects_competitor)
{
    CKey issuer, owner;
    auto mint = Mint(issuer, owner);
    CMutableTransaction mutable_tx;
    mutable_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mutable_tx.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0});
    mint.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{mutable_tx}, 0, mint);
    Sign(mint, issuer);

    Consensus::Params params;
    std::vector<unsigned char> payload;
    UNFT::AppendMagicAndVersion(payload, params);
    const auto body = UNFT::EncodeStateEvent(mint);
    payload.insert(payload.end(), body.begin(), body.end());
    mutable_tx.vout[0].scriptPubKey = CScript() << OP_RETURN << payload;
    const auto transaction = MakeTransactionRef(mutable_tx);
    CBlock block;
    block.vtx.push_back(transaction);

    UNFT::StateDB db({
        .path = fs::temp_directory_path() / "nft_prepare_block_db",
        .cache_bytes = 1 << 20,
        .memory_only = true,
        .wipe_data = false,
        .obfuscate = true,
    });
    UNFT::PreparedBlockState prepared;
    std::string error;
    BOOST_REQUIRE(db.PrepareBlock(block, params, mint.network_genesis, 1, prepared, error));
    BOOST_CHECK_EQUAL(prepared.changes.size(), 1U);
    BOOST_CHECK_EQUAL(prepared.undo.size(), 1U);
    const uint256 block_hash{Filled(60)};
    BOOST_REQUIRE(db.CommitBlock(block_hash, uint256{}, prepared.changes, prepared.undo));

    // Replaying the same mint against persisted state is a competing history.
    UNFT::PreparedBlockState rejected;
    BOOST_CHECK(!db.PrepareBlock(block, params, mint.network_genesis, 2, rejected, error));
    BOOST_CHECK(db.BestBlock() == block_hash);
    BOOST_REQUIRE(db.ReadState(mint.nft_id));

    // Simulate startup on a chain that no longer contains the committed tip.
    BOOST_REQUIRE(db.Reconcile({}, params, mint.network_genesis, error));
    BOOST_CHECK(db.BestBlock().IsNull());
    BOOST_CHECK(!db.ReadState(mint.nft_id));

    // Replay the canonical activated range and verify idempotent recovery.
    const std::vector<UNFT::CanonicalBlock> canonical{{block_hash, 1, block}};
    BOOST_REQUIRE(db.Reconcile(canonical, params, mint.network_genesis, error));
    BOOST_CHECK(db.BestBlock() == block_hash);
    BOOST_REQUIRE(db.ReadState(mint.nft_id));
    BOOST_REQUIRE(db.Reconcile(canonical, params, mint.network_genesis, error));
    BOOST_CHECK(db.BestBlock() == block_hash);
}

BOOST_AUTO_TEST_SUITE_END()
