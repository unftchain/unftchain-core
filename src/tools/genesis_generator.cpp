// Copyright (c) 2025 The Utoshi Group
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <vector>

#include <arith_uint256.h>
#include <hash.h>
#include <primitives/block.h>
#include <script/script.h>
#include <uint256.h>
#include <util/strencodings.h>

static CBlock CreateGenesisBlock(const char* pszTimestamp,
                                 const CScript& genesisOutputScript,
                                 uint32_t nTime,
                                 uint32_t nNonce,
                                 uint32_t nBits,
                                 int32_t nVersion,
                                 const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.version = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    // ScriptSig con el timestamp (estilo Bitcoin)
    txNew.vin[0].scriptSig = CScript()
                             << 486604799
                             << CScriptNum(4)
                             << std::vector<unsigned char>((const unsigned char*)pszTimestamp,
                                                           (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nVersion = nVersion;
    genesis.hashPrevBlock.SetNull();
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    genesis.nTime = nTime;
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;

    return genesis;
}

int main(int argc, char** argv)
{
    // These parameters must match chainparams for Regtest, Testnet, or Mainnet.
    const char* pszTimestamp = "UNFT PoF/PoRe genesis";
    // Use the same public key or script as in chainparams:
    std::string pubkey_hex = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7baa4a90f3a de9f1c09f";
    pubkey_hex.erase(remove_if(pubkey_hex.begin(), pubkey_hex.end(), ::isspace), pubkey_hex.end());
    std::vector<unsigned char> pubkey = ParseHex(pubkey_hex);
    CScript genesisOutputScript = CScript() << pubkey << OP_CHECKSIG;

    uint32_t nTime = 1735862400; // Set the timestamp.
    uint32_t nBits = 0x207fffff; // Typical Regtest value.
    int32_t nVer = 1;
    CAmount reward = 50 * COIN;

    // -------------------------------------------------------------------------------

    CBlock genesis = CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, /*nonce*/ 0, nBits, nVer, reward);
    arith_uint256 target;
    target.SetCompact(nBits);

    // To search over time as well (not usually needed on Regtest),
    // vary nTime in an outer loop. Here we only search over the nonce.
    for (uint32_t nonce = 0;; ++nonce) {
        genesis.nNonce = nonce;
        const uint256 h = genesis.GetHash();
        if (UintToArith256(h) <= target) {
            printf(">>> FOUND!\n");
            printf("hashGenesisBlock = %s\n", h.ToString().c_str());
            printf("hashMerkleRoot   = %s\n", genesis.hashMerkleRoot.ToString().c_str());
            printf("nTime            = %u\n", genesis.nTime);
            printf("nNonce           = %u\n", genesis.nNonce);
            printf("nBits            = 0x%08x\n", genesis.nBits);
            printf("nVersion         = %d\n", genesis.nVersion);
            break;
        }
        if ((nonce & 0xFFFFF) == 0) {
            // Report progress roughly every million iterations.
            printf("… nonce=%u  hash=%s\r", nonce, h.ToString().c_str());
            fflush(stdout);
        }
    }
    return 0;
}
