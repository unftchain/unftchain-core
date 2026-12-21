#ifndef UNFT_FAIRNESS_NODE_SIGNATURE_H
#define UNFT_FAIRNESS_NODE_SIGNATURE_H

#include <cstdint>
#include <pubkey.h>
#include <uint256.h>
#include <vector>

class ArgsManager;
class CKey;

enum NodeRoleFlags : uint32_t {
    ROLE_NONE = 0,
    ROLE_POF = 1 << 0,
    ROLE_PORE = 1 << 1,
    ROLE_HOST = 1 << 2,
    ROLE_STORAGE = 1 << 3,
};

struct NodeRoleSignature {
    uint32_t role{ROLE_NONE};
    CPubKey pubkey;
    std::vector<unsigned char> sig;
};

struct NodeSignatureBundle {
    uint32_t roles{ROLE_NONE};
    std::vector<NodeRoleSignature> signatures;
};

uint32_t ResolveNodeRolesFromArgs(const ArgsManager& args);
uint32_t GetLocalNodeRoles();
bool BuildRoleSignature(const CKey& key, uint32_t role, const uint256& payload, NodeRoleSignature& out);
bool VerifyRoleSignature(const NodeRoleSignature& role_sig, const uint256& payload);
NodeSignatureBundle BuildNodeSignatureBundle(const CKey& key, uint32_t roles, const uint256& payload);
NodeSignatureBundle BuildLocalNodeSignatureBundle(const CKey& key, const uint256& payload);

#endif // UNFT_FAIRNESS_NODE_SIGNATURE_H
