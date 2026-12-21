// Copyright (c) 2025 The Utoshi Group
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef UNFT_STORAGE_RECEIPT_H
#define UNFT_STORAGE_RECEIPT_H

#include <cstdint>
#include <serialize.h>
#include <uint256.h>
#include <vector>

// Public receipt indexing rule, independent of local identity.
inline constexpr uint32_t StorageEpochForHeight(int height)
{
    return height < 0 ? 0 : static_cast<uint32_t>(height) / 100;
}

struct StorageReceipt {
    uint256 storage_id;
    uint256 storage_zki_root;
    uint32_t sla_height{0};
    uint32_t ttl_blocks{0};
    uint16_t replica_index{0};
    uint16_t version{1};
    std::vector<unsigned char> sig_storage;

    SERIALIZE_METHODS(StorageReceipt, obj)
    {
        READWRITE(obj.storage_id,
                  obj.storage_zki_root,
                  obj.sla_height,
                  obj.ttl_blocks,
                  obj.replica_index,
                  obj.version,
                  obj.sig_storage);
    }
};

#endif // UNFT_STORAGE_RECEIPT_H
