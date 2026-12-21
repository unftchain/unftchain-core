#pragma once
#include <vector>
#include <uint256.h>
#include <script/script.h>

class INodeStore {
public:
    virtual std::vector<uint256> GetActiveNodes(int height) const = 0;

    virtual bool GetNodePayoutScript(
        int height,
        const uint256& fingerprint,
        CScript& outScript) const = 0;

    virtual ~INodeStore() = default;
};
