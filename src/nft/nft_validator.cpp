#include <logging.h>
#include <nft/nft_validator.h>
#include <univalue.h>

namespace UNFT {

bool DecodeUNFTPayload(const std::string& json, UNFT::UNFTData& out)
{
    UniValue root;
    if (!root.read(json)) {
        LogPrintf("UNFT[Decode]: ❌ Invalid JSON\n");
        return false;
    }

    if (root.exists("v") && root.exists("t") && root.exists("s")) {
        out.op = root.exists("t") && root["t"].get_str() == "m" ? "mint" : root["t"].get_str();
        out.tick = root.exists("s") ? root["s"].get_str() : "";
        out.id = root.exists("id") ? root["id"].get_str() : "";
        out.creator = root.exists("c") ? root["c"].get_str() : "";
        out.url = root.exists("m") ? root["m"].get_str() : "";
        return true;
    }

    if (!root.exists("p") || root["p"].get_str() != "unf") {
        LogPrintf("UNFT[Decode]: ❌ Missing or invalid 'p' field\n");
        return false;
    }

    out.op = root.exists("op") ? root["op"].get_str() : "";
    out.tick = root.exists("tick") ? root["tick"].get_str() : "";
    out.id = root.exists("id") ? root["id"].get_str() : "";
    out.name = root.exists("name") ? root["name"].get_str() : "";
    out.description = root.exists("description") ? root["description"].get_str() : "";
    out.image = root.exists("image") ? root["image"].get_str() : (root.exists("uri") ? root["uri"].get_str() : "");
    out.mime = root.exists("mime") ? root["mime"].get_str() : "";
    out.collection = root.exists("collection") ? root["collection"].get_str() : "";
    out.creator = root.exists("creator") ? root["creator"].get_str() : "";
    out.attributes_json = root.exists("attributes") ? root["attributes"].write() : "";
    out.url = root.exists("url") ? root["url"].get_str() : out.image;
    out.owner = root.exists("owner") ? root["owner"].get_str() : "";

    return true;
}

bool CheckUNFTBox(const UNFT::UNFTData& d)
{
    if (d.op.empty() || (d.op != "mint" && d.op != "transfer" && d.op != "burn")) {
        LogPrintf("UNFT[Check]: ❌ Invalid operation: %s\n", d.op);
        return false;
    }
    if (d.tick.empty() || d.id.empty()) {
        LogPrintf("UNFT[Check]: ❌ Missing tick or id\n");
        return false;
    }
    if (d.name.size() > 128) {
        LogPrintf("UNFT[Check]: ❌ Name too long\n");
        return false;
    }
    if (d.description.size() > 512) {
        LogPrintf("UNFT[Check]: ❌ Description too long\n");
        return false;
    }
    if (d.image.size() > 256) {
        LogPrintf("UNFT[Check]: ❌ Image URI too long\n");
        return false;
    }
    if (d.mime.size() > 96) {
        LogPrintf("UNFT[Check]: ❌ MIME type too long\n");
        return false;
    }
    if (d.collection.size() > 128) {
        LogPrintf("UNFT[Check]: ❌ Collection too long\n");
        return false;
    }
    if (d.creator.size() > 128) {
        LogPrintf("UNFT[Check]: ❌ Creator too long\n");
        return false;
    }
    return true;
}

} // namespace UNFT
