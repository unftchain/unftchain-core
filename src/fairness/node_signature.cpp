// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <fairness/node_signature.h>

#include <common/args.h>
#include <hash.h>
#include <key.h>
#include <util/time.h>


static uint256 HashRolePayload(uint32_t role, const uint256& payload)
{
    HashWriter hw;
    hw << std::string("NODE_ROLE_SIG_V1");
    hw << role;
    hw << payload;
    return hw.GetHash();
}

uint32_t ResolveNodeRolesFromArgs(const ArgsManager& args)
{
    uint32_t roles = ROLE_NONE;
    if (args.GetBoolArg("-pof", false)) roles |= ROLE_POF;
    if (args.GetBoolArg("-pore", false)) roles |= ROLE_PORE;
    if (args.GetBoolArg("-host", false)) roles |= ROLE_HOST;
    if (args.GetBoolArg("-storage", false)) roles |= ROLE_STORAGE;
    return roles;
}

uint32_t GetLocalNodeRoles()
{
    return ResolveNodeRolesFromArgs(gArgs);
}

bool BuildRoleSignature(const CKey& key, uint32_t role, const uint256& payload, NodeRoleSignature& out)
{
    out.role = role;
    out.pubkey = key.GetPubKey();
    const uint256 h = HashRolePayload(role, payload);
    return key.Sign(h, out.sig);
}

bool VerifyRoleSignature(const NodeRoleSignature& role_sig, const uint256& payload)
{
    const uint256 h = HashRolePayload(role_sig.role, payload);
    return role_sig.pubkey.Verify(h, role_sig.sig);
}

NodeSignatureBundle BuildNodeSignatureBundle(const CKey& key, uint32_t roles, const uint256& payload)
{
    NodeSignatureBundle bundle;
    bundle.roles = roles;

    if (roles & ROLE_POF) {
        NodeRoleSignature sig;
        if (BuildRoleSignature(key, ROLE_POF, payload, sig)) {
            bundle.signatures.push_back(std::move(sig));
        }
    }
    if (roles & ROLE_PORE) {
        NodeRoleSignature sig;
        if (BuildRoleSignature(key, ROLE_PORE, payload, sig)) {
            bundle.signatures.push_back(std::move(sig));
        }
    }
    if (roles & ROLE_HOST) {
        NodeRoleSignature sig;
        if (BuildRoleSignature(key, ROLE_HOST, payload, sig)) {
            bundle.signatures.push_back(std::move(sig));
        }
    }
    if (roles & ROLE_STORAGE) {
        NodeRoleSignature sig;
        if (BuildRoleSignature(key, ROLE_STORAGE, payload, sig)) {
            bundle.signatures.push_back(std::move(sig));
        }
    }

    return bundle;
}

NodeSignatureBundle BuildLocalNodeSignatureBundle(const CKey& key, const uint256& payload)
{
    return BuildNodeSignatureBundle(key, GetLocalNodeRoles(), payload);
}
