// Copyright (c) 2025 The Utoshi Group
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/server.h>

#include <fairness/node_pofstate.h>
#include <fairness/storage_receipt.h>
#include <kernel/cs_main.h>
#include <net_processing.h>
#include <node/context.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <sync.h>
#include <util/strencodings.h>
#include <validation.h>

#include <univalue.h>
#include <optional>
#include <set>

using node::NodeContext;

static UniValue StorageReceiptToUniv(const StorageReceipt& receipt)
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("storage_id", receipt.storage_id.ToString());
    obj.pushKV("storage_zki_root", receipt.storage_zki_root.ToString());
    obj.pushKV("sla_height", receipt.sla_height);
    obj.pushKV("ttl_blocks", receipt.ttl_blocks);
    obj.pushKV("replica_index", receipt.replica_index);
    obj.pushKV("version", receipt.version);
    obj.pushKV("sig_storage", HexStr(receipt.sig_storage));
    obj.pushKV("epoch", StorageEpochForHeight(static_cast<int>(receipt.sla_height)));
    return obj;
}

static StorageReceipt ParseStorageReceipt(const UniValue& obj)
{
    StorageReceipt receipt;
    receipt.storage_id = ParseHashV(obj.find_value("storage_id"), "storage_id");
    receipt.storage_zki_root = ParseHashV(obj.find_value("storage_zki_root"), "storage_zki_root");
    receipt.sla_height = static_cast<uint32_t>(obj.find_value("sla_height").getInt<int64_t>());
    receipt.ttl_blocks = static_cast<uint32_t>(obj.find_value("ttl_blocks").getInt<int64_t>());
    receipt.replica_index = static_cast<uint16_t>(obj.find_value("replica_index").getInt<int>());
    receipt.version = static_cast<uint16_t>(obj.find_value("version").getInt<int>());
    receipt.sig_storage = ParseHexV(obj.find_value("sig_storage"), "sig_storage");
    return receipt;
}

static RPCHelpMan submitstoragereceipt()
{
    return RPCHelpMan{
        "submitstoragereceipt",
        "\nSubmit and gossip a storage receipt to STORAGE/FULLNODE peers.\n",
        {
            {"receipt", RPCArg::Type::OBJ, RPCArg::Optional::NO, "Storage receipt object",
                {
                    {"storage_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Obfuscated file id"},
                    {"storage_zki_root", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Storage node zki_root"},
                    {"sla_height", RPCArg::Type::NUM, RPCArg::Optional::NO, "SLA anchor height"},
                    {"ttl_blocks", RPCArg::Type::NUM, RPCArg::Optional::NO, "TTL in blocks"},
                    {"replica_index", RPCArg::Type::NUM, RPCArg::Optional::NO, "Replica index"},
                    {"version", RPCArg::Type::NUM, RPCArg::Optional::NO, "Receipt version"},
                    {"sig_storage", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Storage signature bytes"},
                }},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "accepted", "Whether the receipt was stored and relayed"},
            }},
        RPCExamples{
            HelpExampleCli("submitstoragereceipt", "'{\"storage_id\":\"...\",\"storage_zki_root\":\"...\",\"sla_height\":100,\"ttl_blocks\":1440,\"replica_index\":0,\"version\":1,\"sig_storage\":\"...\"}'")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            NodeContext& node = EnsureAnyNodeContext(request.context);
            PeerManager& peerman = EnsurePeerman(node);

            const StorageReceipt receipt = ParseStorageReceipt(request.params[0].get_obj());
            const bool accepted = peerman.SubmitStorageReceipt(receipt);

            UniValue out(UniValue::VOBJ);
            out.pushKV("accepted", accepted);
            return out;
        }
    };
}

static RPCHelpMan get_storage_receipts_by_node()
{
    return RPCHelpMan{
        "get_storage_receipts_by_node",
        "\nReturn storage receipts for a given storage_zki_root.\n",
        {
            {"storage_zki_root", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Storage node zki_root"},
            {"epoch", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Optional shard epoch filter"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "storage_zki_root", "Storage node zki_root"},
                {RPCResult::Type::NUM, "count", "Number of receipts"},
                {RPCResult::Type::ARR, "receipts", "Receipts",
                    {
                        {RPCResult::Type::OBJ, "", {}},
                    }},
            }},
        RPCExamples{
            HelpExampleCli("get_storage_receipts_by_node", "\"<zki_root>\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const uint256 storage_zki_root = ParseHashV(request.params[0], "storage_zki_root");
            std::optional<uint32_t> epoch;
            if (request.params.size() > 1 && !request.params[1].isNull()) {
                epoch = static_cast<uint32_t>(request.params[1].getInt<int64_t>());
            }

            std::vector<StorageReceipt> receipts;
            NodePoFStateDB::Get().GetStorageReceiptsByNode(storage_zki_root, receipts, epoch);

            UniValue arr(UniValue::VARR);
            for (const auto& receipt : receipts) {
                arr.push_back(StorageReceiptToUniv(receipt));
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("storage_zki_root", storage_zki_root.ToString());
            out.pushKV("count", static_cast<uint64_t>(receipts.size()));
            out.pushKV("receipts", arr);
            return out;
        }
    };
}

static RPCHelpMan get_storage_receipts_by_id()
{
    return RPCHelpMan{
        "get_storage_receipts_by_id",
        "\nReturn storage receipts for a given storage_id.\n",
        {
            {"storage_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Obfuscated file id"},
            {"epoch", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Optional shard epoch filter"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "storage_id", "Obfuscated file id"},
                {RPCResult::Type::NUM, "count", "Number of receipts"},
                {RPCResult::Type::ARR, "receipts", "Receipts",
                    {
                        {RPCResult::Type::OBJ, "", {}},
                    }},
            }},
        RPCExamples{
            HelpExampleCli("get_storage_receipts_by_id", "\"<storage_id>\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const uint256 storage_id = ParseHashV(request.params[0], "storage_id");
            std::optional<uint32_t> epoch;
            if (request.params.size() > 1 && !request.params[1].isNull()) {
                epoch = static_cast<uint32_t>(request.params[1].getInt<int64_t>());
            }

            std::vector<StorageReceipt> receipts;
            NodePoFStateDB::Get().GetStorageReceiptsById(storage_id, receipts, epoch);

            UniValue arr(UniValue::VARR);
            for (const auto& receipt : receipts) {
                arr.push_back(StorageReceiptToUniv(receipt));
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("storage_id", storage_id.ToString());
            out.pushKV("count", static_cast<uint64_t>(receipts.size()));
            out.pushKV("receipts", arr);
            return out;
        }
    };
}

static RPCHelpMan get_epoch_summary()
{
    return RPCHelpMan{
        "get_epoch_summary",
        "\nReturn storage receipt summary for an epoch.\n",
        {
            {"epoch", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Shard epoch (default: current)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "epoch", "Shard epoch"},
                {RPCResult::Type::NUM, "total_receipts", "Total receipts in epoch"},
                {RPCResult::Type::NUM, "unique_storage_nodes", "Unique storage_zki_root count"},
            }},
        RPCExamples{
            HelpExampleCli("get_epoch_summary", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            NodeContext& node = EnsureAnyNodeContext(request.context);
            ChainstateManager& chainman = EnsureChainman(node);

            uint32_t epoch = 0;
            if (request.params.size() > 0 && !request.params[0].isNull()) {
                epoch = static_cast<uint32_t>(request.params[0].getInt<int64_t>());
            } else {
                const int height = WITH_LOCK(
                    ::cs_main,
                    return chainman.ActiveChain().Height());

                epoch = StorageEpochForHeight(height);
            }

            std::vector<StorageReceipt> receipts;
            NodePoFStateDB::Get().GetStorageReceiptsByEpoch(epoch, receipts);

            std::set<uint256> unique_nodes;
            for (const auto& receipt : receipts) {
                unique_nodes.insert(receipt.storage_zki_root);
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("epoch", epoch);
            out.pushKV("total_receipts", static_cast<uint64_t>(receipts.size()));
            out.pushKV("unique_storage_nodes", static_cast<uint64_t>(unique_nodes.size()));
            return out;
        }
    };
}

void RegisterStorageRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"storage", &submitstoragereceipt},
        {"storage", &get_storage_receipts_by_node},
        {"storage", &get_storage_receipts_by_id},
        {"storage", &get_epoch_summary},
    };
    for (const auto& command : commands) {
        t.appendCommand(command.name, &command);
    }
}
