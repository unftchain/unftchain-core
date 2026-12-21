#pragma once

#include "fairness/inodestore.h"

#include <map>
#include <vector>
#include <uint256.h>
#include <script/script.h>

/**
 * NodeStore
 *
 * On-chain node identity state.
 * Can be snapshotted at a given block height.
 * Reorg-safe when updated in ConnectBlock and DisconnectBlock.
 */
class NodeStore final : public INodeStore
{
public:
    NodeStore() = default;

    // --- INodeStore interface ---
    std::vector<uint256> GetActiveNodes(int height) const override;

    bool GetNodePayoutScript(
        int height,
        const uint256& fingerprint,
        CScript& outScript) const override;

    // State update (not a consensus rule).

    // Call from ConnectBlock.
    void AddOrUpdateNode(
        int height,
        const uint256& fingerprint,
        const CScript& payoutScript,
        bool active);

    // Llamar en DisconnectBlock
    void RemoveNode(
        int height,
        const uint256& fingerprint);

private:
    struct NodeSnapshot {
        bool active{false};
        CScript payoutScript;
    };

    // height -> (fingerprint -> snapshot)
    std::map<int, std::map<uint256, NodeSnapshot>> m_snapshots;
};
