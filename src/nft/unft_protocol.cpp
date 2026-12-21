#include <algorithm>
#include <span>
#include <stdexcept>

#include <consensus/params.h>
#include <logging.h>
#include <nft/unft_protocol.h>
#include <primitives/transaction.h> // CTransaction, CTxIn, CTxOut
#include <script/script.h>          // CScript
#include <script/solver.h>          // TxoutType, Solver
#include <util/strencodings.h>


namespace UNFT {

std::span<const unsigned char> Magic(const Consensus::Params& c)
{
    return std::span<const unsigned char>(c.unft_magic_prefix.data(), c.unft_magic_prefix.size());
}

uint8_t Version(const Consensus::Params& c)
{
    return c.unft_protocol_version;
}

bool HasMagicPrefix(const std::vector<unsigned char>& buf, const Consensus::Params& c)
{
    auto m = Magic(c);
    if (buf.size() < m.size()) return false;
    return std::equal(m.begin(), m.end(), buf.begin());
}

void AppendMagicAndVersion(std::vector<unsigned char>& out, const Consensus::Params& c)
{
    auto m = Magic(c);
    out.insert(out.end(), m.begin(), m.end());
    out.push_back(Version(c)); // UNFT version.
}

uint8_t ExtractVersion(const std::vector<unsigned char>& buf, const Consensus::Params& c)
{
    auto m = Magic(c);
    if (buf.size() <= m.size())
        throw std::runtime_error("UNFT::ExtractVersion: buffer too short");
    return buf[m.size()];
}


// Magic constante
static constexpr unsigned char UNFT_MAGIC_BYTES[] = {'U', 'N', 'F'};

bool IsUNFTPayload(const std::vector<unsigned char>& data)
{
    if (data.size() < 4) return false; // Minimum: "UNF" plus a version byte.
    if (!std::equal(std::begin(UNFT_MAGIC_BYTES), std::end(UNFT_MAGIC_BYTES), data.begin()))
        return false;
    unsigned char ver = data[3];
    return ver >= 0x01 && ver <= 0x7F; // Valid versions.
}

bool IsUNFTTransaction(const CTransaction& tx)
{
    if (tx.vin.empty() && tx.vout.empty())
        return false;

    // 1️⃣ Buscar en inputs (scriptSig)
    for (const auto& txin : tx.vin) {
        CScript::const_iterator it = txin.scriptSig.begin();
        CScript::const_iterator itEnd = txin.scriptSig.end();
        while (it < itEnd) {
            std::vector<unsigned char> data;
            opcodetype opcode;
            if (!txin.scriptSig.GetOp(it, opcode, data)) break;
            if (!data.empty() && IsUNFTPayload(data)) {
                LogPrintf("[UNFT] Payload detectado en input\n");
                return true;
            }
        }
    }

    // 2️⃣ Buscar en outputs (OP_RETURN)
    for (const auto& txout : tx.vout) {
        std::vector<std::vector<unsigned char>> vSolutions;
        TxoutType whichType = Solver(txout.scriptPubKey, vSolutions);

        if (whichType == TxoutType::NULL_DATA) {
            CScript::const_iterator it = txout.scriptPubKey.begin();
            opcodetype opcode;
            std::vector<unsigned char> data;
            if (!txout.scriptPubKey.GetOp(it, opcode, data) || opcode != OP_RETURN) continue;
            if (!txout.scriptPubKey.GetOp(it, opcode, data) || data.empty()) continue;

            if (IsUNFTPayload(data)) {
                LogPrintf("[UNFT] Payload detectado en output (OP_RETURN)\n");
                return true;
            }
        }
    }

    return false;
}


} // namespace UNFT
