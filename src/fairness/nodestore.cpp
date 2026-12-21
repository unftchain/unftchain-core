#include "fairness/nodestore.h"

std::vector<uint256> NodeStore::GetActiveNodes(int height) const
{
    std::vector<uint256> result;

    auto it = m_snapshots.find(height);
    if (it == m_snapshots.end())
        return result;

    for (const auto& [fp, snap] : it->second) {
        if (snap.active) {
            result.push_back(fp);
        }
    }

    return result;
}

bool NodeStore::GetNodePayoutScript(
    int height,
    const uint256& fingerprint,
    CScript& outScript) const
{
    auto itH = m_snapshots.find(height);
    if (itH == m_snapshots.end())
        return false;

    auto itN = itH->second.find(fingerprint);
    if (itN == itH->second.end())
        return false;

    outScript = itN->second.payoutScript;
    return true;
}

void NodeStore::AddOrUpdateNode(
    int height,
    const uint256& fingerprint,
    const CScript& payoutScript,
    bool active)
{
    m_snapshots[height][fingerprint] = NodeSnapshot{
        active,
        payoutScript
    };
}

void NodeStore::RemoveNode(
    int height,
    const uint256& fingerprint)
{
    auto itH = m_snapshots.find(height);
    if (itH == m_snapshots.end())
        return;

    itH->second.erase(fingerprint);
}
