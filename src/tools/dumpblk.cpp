// Copyright (c) 2025 The Utoshi Group
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <streams.h>
#include <util/strencodings.h>
#include <vector>

int main(int argc, char* argv[])
{
    if (argc < 2) {
        std::cerr << "Uso: dumpblk <ruta/blk00000.dat>\n";
        return 1;
    }

    const char* path = argv[1];
    FILE* file = std::fopen(path, "rb");
    if (!file) {
        std::cerr << "No pude abrir " << path << "\n";
        return 1;
    }

    // Read only the first 200 bytes, enough for the header.
    std::vector<unsigned char> buffer(200);
    size_t n = fread(buffer.data(), 1, buffer.size(), file);
    buffer.resize(n);
    fclose(file);

    try {
        DataStream ds{buffer};
        CBlockHeader header;
        ds >> header;

        std::cout << "HASH HEADER: " << header.GetHash().ToString() << "\n";
        std::cout << "Merkle: " << header.hashMerkleRoot.ToString() << "\n";
        std::cout << "nTime: " << header.nTime << "\n";
        std::cout << "nNonce: " << header.nNonce << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Error al deserializar header: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
