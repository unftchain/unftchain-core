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
#include <test/util/setup_common.h>
#include <validation.h>

#include <algorithm>
#include <limits>

BOOST_FIXTURE_TEST_SUITE(nft_state_tests, BasicTestingSetup)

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
    const auto main = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto testnet = CreateChainParams(*m_node.args, ChainType::TESTNET4);
    const auto regtest = CreateChainParams(*m_node.args, ChainType::REGTEST);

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
        .path = m_args.GetDataDirBase() / "nft_state_db",
        .cache_bytes = 1 << 20,
        .memory_only = true,
        .wipe_data = true,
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
        .path = m_args.GetDataDirBase() / "nft_prepare_block_db",
        .cache_bytes = 1 << 20,
        .memory_only = true,
        .wipe_data = true,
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

BOOST_FIXTURE_TEST_SUITE(nft_chainstate_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(connectblock_commits_and_rejects_duplicate_mint)
{
    CKey issuer, owner;
    auto mint = nft_state_tests::Mint(issuer, owner);
    std::copy(Params().GetConsensus().hashGenesisBlock.begin(),
              Params().GetConsensus().hashGenesisBlock.end(),
              mint.network_genesis.begin());
    mint.nft_id = UNFT::DeriveNFTID(mint);

    const auto add_mint = [&](CBlock& block) {
        CMutableTransaction coinbase{*block.vtx[0]};
        const uint32_t event_output = coinbase.vout.size();
        coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0});
        mint.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{coinbase}, event_output, mint);
        nft_state_tests::Sign(mint, issuer);

        std::vector<unsigned char> payload;
        UNFT::AppendMagicAndVersion(payload, Params().GetConsensus());
        const auto body = UNFT::EncodeStateEvent(mint);
        payload.insert(payload.end(), body.begin(), body.end());
        coinbase.vout[event_output].scriptPubKey = CScript() << OP_RETURN << payload;
        block.vtx[0] = MakeTransactionRef(coinbase);
        block.hashMerkleRoot = BlockMerkleRoot(block);
    };

    const CScript payout = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    std::vector<CMutableTransaction> no_transactions;
    CBlock first = CreateBlock(no_transactions, payout, Assert(m_node.chainman)->ActiveChainstate());
    add_mint(first);
    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(first), true, true, nullptr));
    BOOST_CHECK_EQUAL(Assert(m_node.chainman)->ActiveChain().Tip()->GetBlockHash(), first.GetHash());

    std::string reconcile_error;
    {
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(Assert(m_node.chainman)->ActiveChainstate().ReconcileNFTState(reconcile_error),
                              reconcile_error);
    }
    UNFT::NFTState reconciled;
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().GetNFTState(mint.nft_id, reconciled));
    BOOST_CHECK(reconciled.owner_key == nft_state_tests::PublicKey(owner));

    SetMockTime(GetTime() + Params().GetConsensus().nBlockTime + 1);
    CBlock duplicate = CreateBlock(no_transactions, payout, Assert(m_node.chainman)->ActiveChainstate());
    add_mint(duplicate);
    BlockValidationState template_state;
    {
        LOCK(cs_main);
        BOOST_CHECK(!TestBlockValidity(template_state, Params(),
                                       Assert(m_node.chainman)->ActiveChainstate(), duplicate,
                                       Assert(m_node.chainman)->ActiveChain().Tip(),
                                       /*fCheckPOW=*/true, /*fCheckMerkleRoot=*/true));
    }
    BOOST_CHECK_EQUAL(template_state.GetRejectReason(), "bad-nft-state");
    Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(duplicate), true, true, nullptr);
    BOOST_CHECK_EQUAL(Assert(m_node.chainman)->ActiveChain().Tip()->GetBlockHash(), first.GetHash());
    const CBlockIndex* duplicate_index = WITH_LOCK(
        cs_main, return Assert(m_node.chainman)->m_blockman.LookupBlockIndex(duplicate.GetHash()));
    BOOST_REQUIRE(duplicate_index != nullptr);
    BOOST_CHECK(duplicate_index->nStatus & BLOCK_FAILED_MASK);
}

BOOST_AUTO_TEST_CASE(reorg_restores_owner_and_accepts_competing_transfer)
{
    CKey issuer, seller, buyer, competitor;
    auto mint = nft_state_tests::Mint(issuer, seller);
    nft_state_tests::SetKey(buyer, 3);
    nft_state_tests::SetKey(competitor, 4);
    std::copy(Params().GetConsensus().hashGenesisBlock.begin(),
              Params().GetConsensus().hashGenesisBlock.end(),
              mint.network_genesis.begin());
    mint.nft_id = UNFT::DeriveNFTID(mint);

    const auto attach_event = [&](CBlock& block, UNFT::StateEvent& event, const CKey& signer) {
        CMutableTransaction coinbase{*block.vtx[0]};
        const uint32_t event_output = coinbase.vout.size();
        coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0});
        event.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{coinbase}, event_output, event);
        nft_state_tests::Sign(event, signer);
        std::vector<unsigned char> payload;
        UNFT::AppendMagicAndVersion(payload, Params().GetConsensus());
        const auto body = UNFT::EncodeStateEvent(event);
        payload.insert(payload.end(), body.begin(), body.end());
        coinbase.vout[event_output].scriptPubKey = CScript() << OP_RETURN << payload;
        block.vtx[0] = MakeTransactionRef(coinbase);
        block.hashMerkleRoot = BlockMerkleRoot(block);
    };

    const CScript payout = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    std::vector<CMutableTransaction> none;
    CBlock mint_block = CreateBlock(none, payout, Assert(m_node.chainman)->ActiveChainstate());
    attach_event(mint_block, mint, issuer);
    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(mint_block), true, true, nullptr));

    UNFT::Key32 mint_txid;
    const uint256 mint_hash = mint_block.vtx[0]->GetHash();
    std::copy(mint_hash.begin(), mint_hash.end(), mint_txid.begin());
    UNFT::StateEvent transfer;
    transfer.operation = UNFT::EventOperation::TRANSFER;
    transfer.network_genesis = mint.network_genesis;
    transfer.nft_id = mint.nft_id;
    transfer.sequence = 1;
    transfer.previous_txid = mint_txid;
    transfer.issuer_key = mint.issuer_key;
    transfer.owner_key = nft_state_tests::PublicKey(seller);
    transfer.next_owner_key = nft_state_tests::PublicKey(buyer);

    SetMockTime(GetTime() + Params().GetConsensus().nBlockTime + 1);
    CBlock transfer_block = CreateBlock(none, payout, Assert(m_node.chainman)->ActiveChainstate());
    attach_event(transfer_block, transfer, seller);
    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(transfer_block), true, true, nullptr));

    UNFT::NFTState state;
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().GetNFTState(mint.nft_id, state));
    BOOST_CHECK(state.owner_key == nft_state_tests::PublicKey(buyer));

    {
        LOCK(cs_main);
        CVerifyDB verifier{Assert(m_node.chainman)->GetNotifications()};
        BOOST_CHECK(verifier.VerifyDB(Assert(m_node.chainman)->ActiveChainstate(),
                                      Params().GetConsensus(),
                                      Assert(m_node.chainman)->ActiveChainstate().CoinsTip(),
                                      /*nCheckLevel=*/4, /*nCheckDepth=*/2) ==
                    VerifyDBResult::SUCCESS);
    }

    BlockValidationState invalidation_state;
    CBlockIndex* transfer_index = WITH_LOCK(
        cs_main, return Assert(m_node.chainman)->m_blockman.LookupBlockIndex(transfer_block.GetHash()));
    BOOST_REQUIRE(transfer_index != nullptr);
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().InvalidateBlock(invalidation_state, transfer_index));
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().GetNFTState(mint.nft_id, state));
    BOOST_CHECK(state.owner_key == nft_state_tests::PublicKey(seller));

    UNFT::StateEvent competing = transfer;
    competing.next_owner_key = nft_state_tests::PublicKey(competitor);
    SetMockTime(GetTime() + Params().GetConsensus().nBlockTime + 1);
    CBlock competing_block = CreateBlock(none, payout, Assert(m_node.chainman)->ActiveChainstate());
    attach_event(competing_block, competing, seller);
    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(competing_block), true, true, nullptr));
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().GetNFTState(mint.nft_id, state));
    BOOST_CHECK(state.owner_key == nft_state_tests::PublicKey(competitor));
}

BOOST_AUTO_TEST_CASE(connectblock_accepts_atomic_sale_with_exact_unft_payment)
{
    CKey issuer, seller, buyer;
    auto mint = nft_state_tests::Mint(issuer, seller);
    nft_state_tests::SetKey(buyer, 3);
    std::copy(Params().GetConsensus().hashGenesisBlock.begin(),
              Params().GetConsensus().hashGenesisBlock.end(),
              mint.network_genesis.begin());
    mint.nft_id = UNFT::DeriveNFTID(mint);

    const CScript payout = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    std::vector<CMutableTransaction> none;
    CBlock mint_block = CreateBlock(none, payout, Assert(m_node.chainman)->ActiveChainstate());
    {
        CMutableTransaction coinbase{*mint_block.vtx[0]};
        const uint32_t event_output = coinbase.vout.size();
        coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0});
        mint.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{coinbase}, event_output, mint);
        nft_state_tests::Sign(mint, issuer);
        std::vector<unsigned char> payload;
        UNFT::AppendMagicAndVersion(payload, Params().GetConsensus());
        const auto body = UNFT::EncodeStateEvent(mint);
        payload.insert(payload.end(), body.begin(), body.end());
        coinbase.vout[event_output].scriptPubKey = CScript() << OP_RETURN << payload;
        mint_block.vtx[0] = MakeTransactionRef(coinbase);
        mint_block.hashMerkleRoot = BlockMerkleRoot(mint_block);
    }
    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(mint_block), true, true, nullptr));

    UNFT::Key32 mint_txid;
    const uint256 mint_hash = mint_block.vtx[0]->GetHash();
    std::copy(mint_hash.begin(), mint_hash.end(), mint_txid.begin());
    UNFT::StateEvent sale;
    sale.operation = UNFT::EventOperation::SALE;
    sale.network_genesis = mint.network_genesis;
    sale.nft_id = mint.nft_id;
    sale.sequence = 1;
    sale.previous_txid = mint_txid;
    sale.issuer_key = mint.issuer_key;
    sale.owner_key = nft_state_tests::PublicKey(seller);
    sale.next_owner_key = nft_state_tests::PublicKey(buyer);
    sale.price_atoms = COIN;
    sale.seller_output = 0;
    sale.expiry_height = Assert(m_node.chainman)->ActiveChain().Height() + 10;

    const CScript seller_payment = CScript() << ToByteVector(seller.GetPubKey()) << OP_CHECKSIG;
    CSHA256().Write(seller_payment.data(), seller_payment.size()).Finalize(sale.seller_script_hash.data());
    const CAmount input_value = m_coinbase_txns[0]->vout[0].nValue;
    const CAmount fee = 10'000;
    const CScript buyer_change = payout;
    std::vector<CTxOut> draft_outputs{
        CTxOut{static_cast<CAmount>(sale.price_atoms), seller_payment},
        CTxOut{input_value - static_cast<CAmount>(sale.price_atoms) - fee, buyer_change},
        CTxOut{0, CScript() << OP_RETURN << std::vector<unsigned char>{0}},
    };
    const std::vector<COutPoint> inputs{{m_coinbase_txns[0]->GetHash(), 0}};
    CMutableTransaction draft = CreateValidTransaction(
        {m_coinbase_txns[0]}, inputs, /*input_height=*/1, {coinbaseKey},
        draft_outputs, std::nullopt, std::nullopt).first;
    sale.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{draft}, 2, sale);
    nft_state_tests::Sign(sale, seller);
    std::vector<unsigned char> sale_payload;
    UNFT::AppendMagicAndVersion(sale_payload, Params().GetConsensus());
    const auto sale_body = UNFT::EncodeStateEvent(sale);
    sale_payload.insert(sale_payload.end(), sale_body.begin(), sale_body.end());
    draft_outputs[2].scriptPubKey = CScript() << OP_RETURN << sale_payload;

    CMutableTransaction sale_tx = CreateValidTransaction(
        {m_coinbase_txns[0]}, inputs, /*input_height=*/1, {coinbaseKey},
        draft_outputs, std::nullopt, std::nullopt).first;
    BOOST_CHECK(UNFT::ComputeTransactionCommitment(CTransaction{sale_tx}, 2, sale) == sale.transaction_commitment);

    SetMockTime(GetTime() + Params().GetConsensus().nBlockTime + 1);
    CBlock sale_block = CreateBlock({sale_tx}, payout, Assert(m_node.chainman)->ActiveChainstate());
    CMutableTransaction sale_coinbase{*sale_block.vtx[0]};
    CAmount total_reward{fee};
    for (size_t i = 0; i < 4; ++i) total_reward += sale_coinbase.vout[i].nValue;
    sale_coinbase.vout[0].nValue = (total_reward * 845) / 1000;
    sale_coinbase.vout[1].nValue = (total_reward * 100) / 1000;
    sale_coinbase.vout[2].nValue = (total_reward * 50) / 1000;
    sale_coinbase.vout[3].nValue = total_reward - sale_coinbase.vout[0].nValue -
                                  sale_coinbase.vout[1].nValue - sale_coinbase.vout[2].nValue;
    sale_block.vtx[0] = MakeTransactionRef(sale_coinbase);
    sale_block.hashMerkleRoot = BlockMerkleRoot(sale_block);
    sale_block.nNonce = 0;
    while (!CheckProofOfWork(sale_block.GetHash(), sale_block.nBits, Params().GetConsensus())) {
        ++sale_block.nNonce;
    }
    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(sale_block), true, true, nullptr));

    UNFT::NFTState state;
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().GetNFTState(mint.nft_id, state));
    BOOST_CHECK(state.owner_key == nft_state_tests::PublicKey(buyer));

    BlockValidationState invalidation_state;
    CBlockIndex* sale_index = WITH_LOCK(
        cs_main, return Assert(m_node.chainman)->m_blockman.LookupBlockIndex(sale_block.GetHash()));
    BOOST_REQUIRE(sale_index != nullptr);
    BOOST_REQUIRE_MESSAGE(
        Assert(m_node.chainman)->ActiveChainstate().InvalidateBlock(invalidation_state, sale_index),
        invalidation_state.ToString());
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().GetNFTState(mint.nft_id, state));
    BOOST_CHECK(state.owner_key == nft_state_tests::PublicKey(seller));
    {
        LOCK(m_node.mempool->cs);
        BOOST_CHECK(m_node.mempool->exists(GenTxid::Txid(sale_tx.GetHash())));
    }
}

BOOST_AUTO_TEST_CASE(mempool_reserves_one_pending_transition_per_nft)
{
    CKey issuer, seller, buyer, competitor;
    auto mint = nft_state_tests::Mint(issuer, seller);
    nft_state_tests::SetKey(buyer, 3);
    nft_state_tests::SetKey(competitor, 4);
    std::copy(Params().GetConsensus().hashGenesisBlock.begin(),
              Params().GetConsensus().hashGenesisBlock.end(),
              mint.network_genesis.begin());
    mint.nft_id = UNFT::DeriveNFTID(mint);

    const CScript payout = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    std::vector<CMutableTransaction> none;
    CBlock mint_block = CreateBlock(none, payout, Assert(m_node.chainman)->ActiveChainstate());
    CMutableTransaction mint_coinbase{*mint_block.vtx[0]};
    const uint32_t mint_output = mint_coinbase.vout.size();
    mint_coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>{0});
    mint.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{mint_coinbase}, mint_output, mint);
    nft_state_tests::Sign(mint, issuer);
    std::vector<unsigned char> mint_payload;
    UNFT::AppendMagicAndVersion(mint_payload, Params().GetConsensus());
    const auto mint_body = UNFT::EncodeStateEvent(mint);
    mint_payload.insert(mint_payload.end(), mint_body.begin(), mint_body.end());
    mint_coinbase.vout[mint_output].scriptPubKey = CScript() << OP_RETURN << mint_payload;
    mint_block.vtx[0] = MakeTransactionRef(mint_coinbase);
    mint_block.hashMerkleRoot = BlockMerkleRoot(mint_block);
    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(mint_block), true, true, nullptr));

    UNFT::Key32 mint_txid;
    const uint256 mint_hash = mint_block.vtx[0]->GetHash();
    std::copy(mint_hash.begin(), mint_hash.end(), mint_txid.begin());
    const auto make_transfer = [&](size_t coinbase_index, const CKey& next_owner, CAmount fee) {
        UNFT::StateEvent transfer;
        transfer.operation = UNFT::EventOperation::TRANSFER;
        transfer.network_genesis = mint.network_genesis;
        transfer.nft_id = mint.nft_id;
        transfer.sequence = 1;
        transfer.previous_txid = mint_txid;
        transfer.issuer_key = mint.issuer_key;
        transfer.owner_key = nft_state_tests::PublicKey(seller);
        transfer.next_owner_key = nft_state_tests::PublicKey(next_owner);

        const CAmount value = m_coinbase_txns[coinbase_index]->vout[0].nValue;
        std::vector<CTxOut> outputs{
            CTxOut{value - fee, payout},
            CTxOut{0, CScript() << OP_RETURN << std::vector<unsigned char>{0}},
        };
        const std::vector<COutPoint> inputs{{m_coinbase_txns[coinbase_index]->GetHash(), 0}};
        CMutableTransaction draft = CreateValidTransaction(
            {m_coinbase_txns[coinbase_index]}, inputs, static_cast<int>(coinbase_index + 1),
            {coinbaseKey}, outputs, std::nullopt, std::nullopt).first;
        transfer.transaction_commitment = UNFT::ComputeTransactionCommitment(CTransaction{draft}, 1, transfer);
        nft_state_tests::Sign(transfer, seller);
        std::vector<unsigned char> payload;
        UNFT::AppendMagicAndVersion(payload, Params().GetConsensus());
        const auto body = UNFT::EncodeStateEvent(transfer);
        payload.insert(payload.end(), body.begin(), body.end());
        outputs[1].scriptPubKey = CScript() << OP_RETURN << payload;
        return CreateValidTransaction(
            {m_coinbase_txns[coinbase_index]}, inputs, static_cast<int>(coinbase_index + 1),
            {coinbaseKey}, outputs, std::nullopt, std::nullopt).first;
    };

    const CMutableTransaction first = make_transfer(0, buyer, 10'000);
    const CMutableTransaction competing = make_transfer(1, competitor, 0);
    SetMockTime(GetTime() + Params().GetConsensus().nBlockTime + 1);
    CBlock competing_block = CreateBlock({competing}, payout, Assert(m_node.chainman)->ActiveChainstate());

    // A package child may spend a normal output from the parent, but it must
    // not stage a second transition from the same confirmed NFT state.
    UNFT::StateEvent package_competitor;
    package_competitor.operation = UNFT::EventOperation::TRANSFER;
    package_competitor.network_genesis = mint.network_genesis;
    package_competitor.nft_id = mint.nft_id;
    package_competitor.sequence = 1;
    package_competitor.previous_txid = mint_txid;
    package_competitor.issuer_key = mint.issuer_key;
    package_competitor.owner_key = nft_state_tests::PublicKey(seller);
    package_competitor.next_owner_key = nft_state_tests::PublicKey(competitor);
    const CAmount child_fee = 10'000;
    std::vector<CTxOut> child_outputs{
        CTxOut{first.vout[0].nValue - child_fee, payout},
        CTxOut{0, CScript() << OP_RETURN << std::vector<unsigned char>{0}},
    };
    const CTransactionRef first_ref = MakeTransactionRef(first);
    const std::vector<COutPoint> child_inputs{{first.GetHash(), 0}};
    CMutableTransaction child_draft = CreateValidTransaction(
        {first_ref}, child_inputs, Assert(m_node.chainman)->ActiveChain().Height() + 1,
        {coinbaseKey}, child_outputs, std::nullopt, std::nullopt).first;
    package_competitor.transaction_commitment =
        UNFT::ComputeTransactionCommitment(CTransaction{child_draft}, 1, package_competitor);
    nft_state_tests::Sign(package_competitor, seller);
    std::vector<unsigned char> child_payload;
    UNFT::AppendMagicAndVersion(child_payload, Params().GetConsensus());
    const auto child_body = UNFT::EncodeStateEvent(package_competitor);
    child_payload.insert(child_payload.end(), child_body.begin(), child_body.end());
    child_outputs[1].scriptPubKey = CScript() << OP_RETURN << child_payload;
    const CMutableTransaction package_child = CreateValidTransaction(
        {first_ref}, child_inputs, Assert(m_node.chainman)->ActiveChain().Height() + 1,
        {coinbaseKey}, child_outputs, std::nullopt, std::nullopt).first;
    const CTransactionRef child_ref = MakeTransactionRef(package_child);
    const PackageMempoolAcceptResult package_result = [&] {
        LOCK(cs_main);
        return ProcessNewPackage(Assert(m_node.chainman)->ActiveChainstate(),
                                 *m_node.mempool, {first_ref, child_ref},
                                 /*test_accept=*/true, /*client_maxfeerate=*/{});
    }();
    const auto child_result = package_result.m_tx_results.find(child_ref->GetWitnessHash());
    BOOST_REQUIRE(child_result != package_result.m_tx_results.end());
    BOOST_CHECK(child_result->second.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(child_result->second.m_state.GetRejectReason(), "nft-state-conflict");

    const MempoolAcceptResult first_result = [&] {
        LOCK(cs_main);
        return Assert(m_node.chainman)->ProcessTransaction(MakeTransactionRef(first));
    }();
    BOOST_REQUIRE_MESSAGE(first_result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                          "first NFT transfer rejected: " << first_result.m_state.GetRejectReason()
                          << " (" << first_result.m_state.GetDebugMessage() << ")");

    const MempoolAcceptResult competing_result = [&] {
        LOCK(cs_main);
        return Assert(m_node.chainman)->ProcessTransaction(MakeTransactionRef(competing));
    }();
    BOOST_CHECK(competing_result.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(competing_result.m_state.GetRejectReason(), "nft-state-conflict");

    const CMutableTransaction replacement = make_transfer(0, competitor, 30'000);
    const MempoolAcceptResult replacement_result = [&] {
        LOCK(cs_main);
        return Assert(m_node.chainman)->ProcessTransaction(MakeTransactionRef(replacement));
    }();
    BOOST_REQUIRE_MESSAGE(replacement_result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                          "NFT RBF rejected: " << replacement_result.m_state.GetRejectReason()
                          << " (" << replacement_result.m_state.GetDebugMessage() << ")");
    {
        LOCK(m_node.mempool->cs);
        BOOST_CHECK(!m_node.mempool->exists(GenTxid::Txid(first.GetHash())));
        BOOST_CHECK(m_node.mempool->exists(GenTxid::Txid(replacement.GetHash())));
    }

    BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(
        std::make_shared<const CBlock>(competing_block), true, true, nullptr));
    UNFT::NFTState confirmed;
    BOOST_REQUIRE(Assert(m_node.chainman)->ActiveChainstate().GetNFTState(mint.nft_id, confirmed));
    BOOST_CHECK(confirmed.owner_key == nft_state_tests::PublicKey(competitor));
    {
        LOCK(m_node.mempool->cs);
        BOOST_CHECK(!m_node.mempool->exists(GenTxid::Txid(replacement.GetHash())));
    }
}

BOOST_AUTO_TEST_SUITE_END()
