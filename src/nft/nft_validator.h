#pragma once
#include <string>
#include <univalue.h>

namespace UNFT {

struct UNFTData {
    std::string op;
    std::string tick;
    std::string id;
    std::string name;
    std::string description;
    std::string image;
    std::string mime;
    std::string collection;
    std::string creator;
    std::string attributes_json;
    std::string url;
    std::string owner;
};

bool DecodeUNFTPayload(const std::string& json, UNFTData& out);
bool CheckUNFTBox(const UNFTData& d);

} // namespace UNFT
