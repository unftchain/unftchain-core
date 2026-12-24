// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// Copyright (c) 2025 The Utoshi Group (UNFTChain modifications)

#include <kernel/chainparams.h>

#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <hash.h>
#include <key_io.h>
#include <kernel/messagestartchars.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <type_traits>

using namespace util::hex_literals;

// Workaround MSVC bug triggering C7595 when calling consteval constructors in
// initializer lists.
// A fix may be on the way:
// https://developercommunity.visualstudio.com/t/consteval-conversion-function-fails/1579014
#if defined(_MSC_VER)
auto consteval_ctor(auto&& input) { return input; }
#else
#define consteval_ctor(input) (input)
#endif

static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.version = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime = nTime;
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

/**
 * Build the genesis block. Note that the output of its generation
 * transaction cannot be spent since it did not originally exist in the
 * database.
 *
 CBlock(hash=000000000019d6, ver=1, hashPrevBlock=00000000000000, hashMerkleRoot=4a5e1e, nTime=1231006505, nBits=1d00ffff, nNonce=2083236893, vtx=1)
 CTransaction(hash=4a5e1e, ver=1, vin.size=1, vout.size=1, nLockTime=0)
    CTxIn(COutPoint(000000, -1), coinbase 04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73)
      CTxOut(nValue=50.00000000, scriptPubKey=0x5F1DF16B2B704C8A578D0B)*   vMerkleTree: 4a5e1e
 */
//end

static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const char* pszTimestamp = "03/Jan/2025. When decentralization turns to ashes, the Phoenix is reborn in fairness.";
    const CScript genesisOutputScript = CScript() << "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"_hex << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

/**
 * Main network on which people trade goods and services.
 */
class CMainParams : public CChainParams
{
public:
    CMainParams()
    {
        m_chain_type = ChainType::MAIN;
        m_chain_id = "unft-main";
        // Mainnet NFT V2 activation height.
        consensus.nft_state_v2_height = 20423;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();

        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 1;
        consensus.MinBIP9WarningHeight = 0;
        consensus.halving_heights = {
            100000, // first halving
            300000, // second
            600000, // ...&
            1200000,
            2400000};

        // --- Proof of Fairness parameters ---
        consensus.nBlockTime = 600;
        consensus.nSlotLength = 600;
        consensus.nCadenceMaxDrift = 3 * consensus.nBlockTime;
        consensus.nFutureBlockMargin = consensus.nBlockTime;
        consensus.nPoFTimeout = 360;
        consensus.nFairnessTolerance = 60;

        // --- Proof of Fairness - Presence Token ---
        consensus.nPresenceInterval = 6 * 60 * 60; // 6 hours
        consensus.fEnableFairness = true;
        consensus.nFallbackResetThreshold = 25;

        // ---- Off-chain PoRe committee size --
        consensus.nPoReCommittee = 51;
        consensus.nPoReAuditWindow = 80;

        //------ ZKI parameters ------
        consensus.nZkiShards = 5;
        consensus.nZkiThreshold = 3;
        consensus.nZkiHsMaxAge = 24;
        consensus.nZkiHsMinConf = 1;
        consensus.nZkiBanBlocks = 1440;
        consensus.nZkiTrustRecoverEvery = 144;
        consensus.nZkEpoch = 0;
        consensus.zkiNetworkSalt = uint256::ZERO;

        //--- Coinbase reward policy ---
        consensus.scriptStorageNodePool = "uc1q9s3a3q2dnhzxf0vej9w7f4qyhacv2at0dp4kf4";
        consensus.scriptPoRePool = "uc1q88kgytrqykrqs6eyzsv3ag8c63zlxu0t2h38eq";
        consensus.scriptBurn = "uc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnw0zrt";
        consensus.scriptInitialSupplyTreasury = "uc1qm4dks9ldeq96k3pydsm50jt0x0ph66kal80q77";
        consensus.nInitialSupply = 5050000 * COIN;
        consensus.nInitialSupplyHeight = 1;

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay


        // --- Proof of Work difficulty ---
        consensus.powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // Two weeks; not used
        consensus.nPowTargetSpacing = 10 * 60; // Same as above
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.nRuleChangeActivationThreshold = 251; // 50% + 1
        consensus.nMinerConfirmationWindow = 500;       // nPowTargetTimespan / nPowTargetSpacing
        
        // --- Genesis block ---
        genesis = CreateGenesisBlock(1735869600, 0, 0x207fffff, 1, 1 * COIN);
            
        /*
        std::cout << "Genesis hash: "
                << genesis.GetHash().ToString()
                << std::endl;

        std::cout << "Merkle root: "
                << genesis.hashMerkleRoot.ToString()
                << std::endl;
        */
            
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256("7b2ad83470d152867b388cb4224ee88f2e2655400b18b4b8b64b6d649dcd6d7f"));
        assert(genesis.hashMerkleRoot == uint256("55694083acf7e2299ad228a79e628595313a0e956083ec3dbab4ccab8ac2c8ae"));


        // Dedicated UNFT main magic 
        pchMessageStart[0] = 0xdb;
        pchMessageStart[1] = 0x91;
        pchMessageStart[2] = 0xf4;
        pchMessageStart[3] = 0xac;

        // UTC — UNFTCoin.
        // Beyond a symbol, UTC reflects Universal Time Cadence:
        // a globally deterministic mining rhythm where time is measured by fairness, not hardware competition.
        //
        // Network ports:
        nDefaultPort = 35443; // rpc port 35453
        
        // Mobile-first pruning policy.
        // Allow pruning after ~15 days (2160 blocks @ 10 min cadence)
        // to keep storage requirements compatible with mobile / low-resource nodes
        // while preserving a reasonable local history window for sync and recovery.

        nPruneAfterHeight = 1440;

        // Initial mainnet storage estimate up to the first halving.
        // Assumes ~350 KB average block size over 100,000 blocks
        // (~35 GB blockchain data). Non-consensus UI/storage hint only.
        m_assumed_blockchain_size = 35;
        m_assumed_chain_state_size = 1;

        vSeeds.emplace_back("seed-us.unftchain.org.");
        vSeeds.emplace_back("seed-asia.unftchain.org.");
        vSeeds.emplace_back("seed-uk.unftchain.org.");
        vSeeds.emplace_back("seed-fr.unftcoin.com.");
        vSeeds.emplace_back("seed-ge.unftchain.com.");
        vSeeds.emplace_back("seed-host.u-nft.com.");

        // H0: DNS-only bootstrap.
        //
        // Fixed seeds will be generated from stable production nodes
        // after the network has matured, then embedded in a future release.
        // vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_main), std::end(chainparams_seed_main));

        vFixedSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 50); // M...
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 60); // P...
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 178);    // Mainnet private keys

        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x4E, 0x46, 0x54}; // unftxpub
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x4E, 0x46, 0x58}; // unftxprv

        bech32_hrp = "uc";

        [[maybe_unused]] const auto validate_mainnet_pool_address = [this](const std::string& address) {
            return !address.empty() &&
                   address.find("...") == std::string::npos &&
                   IsValidDestinationString(address, *this);
        };

        assert(validate_mainnet_pool_address(consensus.scriptStorageNodePool));
        assert(validate_mainnet_pool_address(consensus.scriptPoRePool));
        assert(validate_mainnet_pool_address(consensus.scriptBurn));
        assert(validate_mainnet_pool_address(consensus.scriptInitialSupplyTreasury));

       
        // --- Empty initial state ---
        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;
        // checkpointData = {};
        chainTxData = {0, 0, 0};

        // m_assumeutxo_data = {};
    }
};

/**
 * Testnet (v4): public test network which is reset from time to time.
 */
class CTestNetParams : public CChainParams
{
public:
    CTestNetParams()
    {
        m_chain_type = ChainType::TESTNET4;
        m_chain_id = "unft-testnet4-porepool-V2";
        // Testnet4-only activation for the OP_RETURN NFT state machine.
        // Mainnet uses a separate activation height.
        consensus.nft_state_v2_height = 11955;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();

        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 1;
        consensus.MinBIP9WarningHeight = 0;

        // --- UNFTChain subsidies and halvings ---
        consensus.halving_heights = {
            100000, // first halving
            300000, // second
            600000, // ...&
            1200000,
            2400000};

        // --- Proof of Fairness parameters ---
        consensus.nBlockTime = 600;
        consensus.nSlotLength = 600;      
        consensus.nCadenceMaxDrift = 3 * consensus.nBlockTime;
        consensus.nFutureBlockMargin = consensus.nBlockTime;
        consensus.nPoFTimeout = 360;      
        consensus.nFairnessTolerance = 60;

        // --- Proof of Fairness - Presence Token ---
        consensus.nPresenceInterval = 6 * 60 * 60; // 6 hours
        consensus.fEnableFairness = true;
        consensus.nFallbackResetThreshold = 10;

       // ---- Off-chain PoRe committee size --
        consensus.nPoReCommittee = 51;
        consensus.nPoReAuditWindow = 80;

        //------ ZKI parameters ------
        consensus.nZkiShards = 5;
        consensus.nZkiThreshold = 3;
        consensus.nZkiHsMaxAge = 24;
        consensus.nZkiHsMinConf = 1;
        consensus.nZkiBanBlocks = 1440;
        consensus.nZkiTrustRecoverEvery = 144;
        consensus.nZkEpoch = 0;
        consensus.zkiNetworkSalt = uint256::ZERO;

        //--- Coinbase reward policy ---
        consensus.scriptStorageNodePool = "ut1q7slf8dsh6xljas4khw8p3hfugx0a5s2lm4e0e6";
        consensus.scriptPoRePool = "ut1qvrpxkfrteprvudd0eu9puad2eqerucctjdakwr"; // Historical Testnet4 PoRe destination.
        consensus.scriptStorageNodePoolV2 = "ut1q0rrrc64jw9p40fn73l5ydc37f6ghkqh70fru3sqn8x82axv9ne3qwk2lp2";
        consensus.scriptPoRePoolV2 = "ut1q4n9mfcunsy5gq4zxzg5fws8ntcv0fs5u8cguycngfd8cuz7kukhqqkv5uc";
        consensus.nRewardPoolsV2Height = 17878;
        consensus.scriptBurn = "ut1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6y9e7t"; // Historical Testnet4 script: preserve before activation.
        consensus.scriptBurnV2 = "ut1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqxl9d7v";
        consensus.nBurnV2Height = 17853;
        consensus.scriptInitialSupplyTreasury = "ut1qvam8gkehz6jkvctszq4ys5lm5qg5c35zhz4wzu";
        consensus.nInitialSupply = 5050000 * COIN;
        consensus.nInitialSupplyHeight = 1;

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay


        // --- Proof of Work difficulty ---
        consensus.powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // Unused because fPowNoRetargeting is enabled
        consensus.nPowTargetSpacing = 10 * 60;            // Same as above
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true; // Fixed difficulty
        consensus.nRuleChangeActivationThreshold = 251; // 50% + 1
        consensus.nMinerConfirmationWindow = 500; 

        // --- Genesis block ---
        genesis = CreateGenesisBlock(1735686010, 4, 0x207fffff, 1, 1 * COIN);

        /*
        std::cout << "Genesis hash: "
        << genesis.GetHash().ToString()
        << std::endl;

        std::cout << "Merkle root: "
        << genesis.hashMerkleRoot.ToString()
        << std::endl;
        */

        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256("1feb289ac03939a34ef549a10cf1f870b579592169f9e6a43f2f87c3d0cefaee"));
        assert(genesis.hashMerkleRoot == uint256("55694083acf7e2299ad228a79e628595313a0e956083ec3dbab4ccab8ac2c8ae"));

        // Dedicated magic for the off-chain PoRe testnet generation.
        pchMessageStart[0] = 0xe1;
        pchMessageStart[1] = 0x55;
        pchMessageStart[2] = 0xe1;
        pchMessageStart[3] = 0x22;

        // UTC-inspired network namespace.
        nDefaultPort = 35243; // rpc port 35253
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 1;
        m_assumed_chain_state_size = 1;

        vSeeds.emplace_back("testnet.unftproof.com.");
        vSeeds.emplace_back("testnetusa.mintiteasy.com.");


        vFixedSeeds.clear();


        // --- Prefixes ---
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);

        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x54, 0x46, 0x54}; // tNFTxpub
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x54, 0x46, 0x58}; // tNFTxprv

        bech32_hrp = "ut";

        // --- Empty initial state ---
        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;
        //checkpointData = {};
        chainTxData = {0, 0, 0};
    }
};


class CRegTestParams : public CChainParams
{
public:
    explicit CRegTestParams(const RegTestOptions& opts)
    {
        m_chain_type = ChainType::REGTEST;
        m_chain_id = "unft-regtest";
        consensus.nft_state_v2_height = 1;
        // unft rules
        consensus.halving_heights = {
            100 /*000*/,
            300 /*000*/,
            600 /*000*/,
            1200 /*000*/,
            2400 /*000*/
        };
        consensus.nSlotLength = 60; // 10 minutes on mainnet
        consensus.nBlockTime = consensus.nSlotLength;
        consensus.nCadenceMaxDrift = 3 * consensus.nBlockTime;
        consensus.nFutureBlockMargin = consensus.nBlockTime;
        consensus.nPoFTimeout = 36; // 360 seconds on mainnet
        consensus.nFairnessTolerance = 10;

        // --- Proof of Fairness - Presence Token ---
        consensus.nPresenceInterval = 60 * 2; // 6 hours on mainnet
        consensus.fEnableFairness = true;
        consensus.nFallbackResetThreshold = 3;
        consensus.nPoReCommittee = 3;

        //--- Coinbase reward policy ---
        consensus.scriptStorageNodePool = "UNFT1FullNodePoolAddress";
        consensus.scriptPoRePool = "UNFT1PoRePoolAddress";
        consensus.scriptBurn = "UNFTBurnAddress999999999";

        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.BIP34Height = 1; // Always active unless overridden
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;  // Always active unless overridden
        consensus.BIP66Height = 1;  // Always active unless overridden
        consensus.CSVHeight = 1;    // Always active unless overridden
        consensus.SegwitHeight = 0; // Always active unless overridden
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 24 * 60 * 60; // one day
        consensus.nPowTargetSpacing = 10 * 60;

        consensus.enforce_BIP94 = opts.enforce_bip94;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 108; // 75% for testchains
        consensus.nMinerConfirmationWindow = 144;       // Faster than normal for regtest (144 instead of 2016)

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xbf;
        pchMessageStart[2] = 0xb5;
        pchMessageStart[3] = 0xda;
        nDefaultPort = 18444;
        nPruneAfterHeight = opts.fastprune ? 100 : 1000;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        for (const auto& [dep, height] : opts.activation_heights) {
            switch (dep) {
            case Consensus::BuriedDeployment::DEPLOYMENT_SEGWIT:
                consensus.SegwitHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_HEIGHTINCB:
                consensus.BIP34Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DERSIG:
                consensus.BIP66Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CLTV:
                consensus.BIP65Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CSV:
                consensus.CSVHeight = int{height};
                break;
            }
        }

        for (const auto& [deployment_pos, version_bits_params] : opts.version_bits_parameters) {
            consensus.vDeployments[deployment_pos].nStartTime = version_bits_params.start_time;
            consensus.vDeployments[deployment_pos].nTimeout = version_bits_params.timeout;
            consensus.vDeployments[deployment_pos].min_activation_height = version_bits_params.min_activation_height;
        }

        genesis = CreateGenesisBlock(1735868400, 0, 0x207fffff, 1, 1 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"53240bcb0a16d33c1731d295ed8e0ea0c5bbcff436e380b9d06901f3b10118f4"});
        assert(genesis.hashMerkleRoot == uint256{"55694083acf7e2299ad228a79e628595313a0e956083ec3dbab4ccab8ac2c8ae"});

        vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
        vSeeds.clear();
        vSeeds.emplace_back("dummySeed.invalid.");

        fDefaultConsistencyChecks = true;
        m_is_mockable_chain = true;

        checkpointData = {
            {
                {0, uint256{"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"}},
            }};

        m_assumeutxo_data = {
            {
                // For use by unit tests
                .height = 110,
                .hash_serialized = AssumeutxoHash{uint256{"377d72c44107457dfaf8c687b09c81d956e84c8aedd8b57347f946ed1bced7a5"}},
                .m_chain_tx_count = 111,
                .blockhash = consteval_ctor(uint256{"2649aeb514396da5fe0d4e7ee6a20ab1f7689527a7847ff9c8f7e2521e8afb88"}),
            },
            {
                // For use by fuzz target src/test/fuzz/utxo_snapshot.cpp
                .height = 200,
                .hash_serialized = AssumeutxoHash{uint256{"4f34d431c3e482f6b0d67b64609ece3964dc8d7976d02ac68dd7c9c1421738f2"}},
                .m_chain_tx_count = 201,
                .blockhash = consteval_ctor(uint256{"5e93653318f294fb5aa339d00bbf8cf1c3515488ad99412c37608b139ea63b27"}),
            },
            {
                // For use by test/functional/feature_assumeutxo.py
                .height = 299,
                .hash_serialized = AssumeutxoHash{uint256{"a4bf3407ccb2cc0145c49ebba8fa91199f8a3903daf0883875941497d2493c27"}},
                .m_chain_tx_count = 334,
                .blockhash = consteval_ctor(uint256{"3bb7ce5eba0be48939b7a521ac1ba9316afee2c7bada3a0cca24188e6d7d96c0"}),
            },
        };

        chainTxData = ChainTxData{
            0,
            0,
            0};

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "bcrt";
    }
};

std::unique_ptr<const CChainParams> CChainParams::RegTest(const RegTestOptions& options)
{
    return std::make_unique<const CRegTestParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::Main()
{
    return std::make_unique<const CMainParams>();
}


std::unique_ptr<const CChainParams> CChainParams::TestNet4()
{
    return std::make_unique<const CTestNetParams>();
}

std::vector<int> CChainParams::GetAvailableSnapshotHeights() const
{
    std::vector<int> heights;
    heights.reserve(m_assumeutxo_data.size());

    for (const auto& data : m_assumeutxo_data) {
        heights.emplace_back(data.height);
    }
    return heights;
}

std::optional<ChainType> GetNetworkForMagic(const MessageStartChars& message)
{
    const auto mainnet_msg = CChainParams::Main()->MessageStart();
    const auto testnet4_msg = CChainParams::TestNet4()->MessageStart();
    const auto regtest_msg = CChainParams::RegTest({})->MessageStart();
    if (std::ranges::equal(message, mainnet_msg)) {
        return ChainType::MAIN;
    } else if (std::ranges::equal(message, testnet4_msg)) {
        return ChainType::TESTNET4;
    } else if (std::ranges::equal(message, regtest_msg)) {
        return ChainType::REGTEST;
    }
    return std::nullopt;
}
