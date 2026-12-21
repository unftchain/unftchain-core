#include <logging.h>
#include <nft/unft_index.h>
#include <nft/nft_validator.h>
#include <validation.h>

namespace UNFT {

static RecursiveMutex cs_nftindex;
static std::map<uint256, UNFT::UNFTData> mapNFTIndex GUARDED_BY(cs_nftindex);

void IndexNFT(const uint256& txid, const UNFT::UNFTData& data)
{
    LOCK(cs_nftindex);
    mapNFTIndex[txid] = data;
    LogPrintf("UNFT[Index]: NFT '%s' (%s #%s) indexado en %s\n",
              data.name, data.tick, data.id, txid.ToString());
}

bool GetNFT(const uint256& txid, UNFT::UNFTData& out)
{
    LOCK(cs_nftindex);
    auto it = mapNFTIndex.find(txid);
    if (it == mapNFTIndex.end()) return false;
    out = it->second;
    return true;
}

UniValue ToJSON(const UNFT::UNFTData& d)
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("op", d.op);
    obj.pushKV("tick", d.tick);
    obj.pushKV("id", d.id);
    obj.pushKV("name", d.name);
    obj.pushKV("url", d.url);
    obj.pushKV("owner", d.owner);
    return obj;
}

UniValue ListAll()
{
    UniValue arr(UniValue::VARR);
    LOCK(cs_nftindex);
    for (const auto& [txid, d] : mapNFTIndex) {
        UniValue entry = ToJSON(d);
        entry.pushKV("txid", txid.ToString());
        arr.push_back(entry);
    }
    return arr;
}

} // namespace UNFT
