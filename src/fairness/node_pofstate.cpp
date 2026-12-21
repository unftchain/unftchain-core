// Copyright (c) 2025 The Utoshi Group
// Fairness Protocol: Concept by Utoshi Tanomako
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "fairness/node_pofstate.h"
#include "fairness/pof.h"
#include <algorithm> // std::remove, std::remove_if
#include <cctype>    // ::isspace
#include <crypto/common.h>
#include <dbwrapper.h>
#include <dirent.h> // opendir, readdir, closedir
#include <fstream>  // std::ifstream
#include <hash.h>
#include <logging.h>
#include <node/context.h>
#include <random.h>
#include <span.h>
#include <sstream> // std::stringstream
#include <string>
#include <uint256.h>
#include <unistd.h> // gethostname
#include <util/fs.h>
#include <util/serfloat.h>
#include <util/strencodings.h>
#include <vector>
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <iphlpapi.h>
    #include <stdio.h>
#else
    #include <ifaddrs.h> // getifaddrs, freeifaddrs
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
#endif


extern std::unique_ptr<CDBWrapper> g_pofdb;

void InitPoFDb(const fs::path& datadir)
{
    fs::path path = datadir / "pof"; // carpeta db PoF
    DBParams params;
    params.path = path;
    params.cache_bytes = 1 << 20;
    params.memory_only = false;

    g_pofdb = std::make_unique<CDBWrapper>(params);
}

static uint64_t FingerprintToId(const uint256& fp)
{
    // Interpret the first eight hash bytes as a uint64_t.
    uint64_t raw = ReadLE64(MakeUCharSpan(fp).data());

    // Limit the value to the nonnegative int64_t range (0 to 2^63 - 1).
    return raw & 0x7FFFFFFFFFFFFFFFULL;
}


uint256 LoadMacHash()
{
    uint64_t nid = NodePoFStateDB::Get().LoadNodeIdFromDB();
    std::string nid_str = std::to_string(nid);

    std::vector<unsigned char> bytes(nid_str.begin(), nid_str.end());
    return Hash(bytes);
}

// --- Helpers ---
std::string ReadFileTrimmed(const std::string& path)
{
    std::ifstream file(path);
    if (!file.is_open()) return "";
    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string result = buffer.str();
    result.erase(std::remove(result.begin(), result.end(), '\n'), result.end());
    result.erase(std::remove(result.begin(), result.end(), '\r'), result.end());
    result.erase(std::remove_if(result.begin(), result.end(), ::isspace), result.end());
    return result;
}

std::string GetDiskSerial()
{
    const char* path = "/dev/disk/by-id/";
    DIR* dir = opendir(path);
    if (!dir) return "";

    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name(entry->d_name);

        if (name == "." || name == "..") continue;
        if (name.find("part") != std::string::npos) continue;

        closedir(dir);
        return name;
    }

    closedir(dir);
    return "";
}

uint256 LoadHWID()
{
    std::string hwid;
    if (!g_pofdb->Read("hwid", hwid)) {
        hwid = ReadFileTrimmed("/etc/machine-id");

        if (hwid.empty()) {
            unsigned char rand_bytes[32];
            GetStrongRandBytes(rand_bytes);
            hwid = HexStr(Span<const unsigned char>(rand_bytes, sizeof(rand_bytes)));
            LogPrintf("PoF: randomly generated HWID %s\n", hwid);
        } else {
            LogPrintf("PoF: HWID read from /etc/machine-id %s\n", hwid);
        }

        g_pofdb->Write("hwid", hwid);
    }
    std::vector<unsigned char> bytes(hwid.begin(), hwid.end());
    return Hash(bytes);
}

std::string LoadLocalSerial()
{
    std::string serial;
    if (!g_pofdb->Read("localSerial", serial)) {
        serial = GetDiskSerial();

        if (serial.empty() || serial == "Default string") {
            unsigned char rand_bytes[16];
            GetStrongRandBytes(rand_bytes);
            serial = HexStr(Span<const unsigned char>(rand_bytes, sizeof(rand_bytes)));
            LogPrintf("PoF: randomly generated serial %s\n", serial);
        } else {
            LogPrintf("PoF: serial read from /dev/disk/by-id: %s\n", serial);
        }

        g_pofdb->Write("localSerial", serial);
    }
    return serial;
}

uint256 ComputeNodeFingerPrint(const uint256& hwid, const std::string& serial)
{
    std::vector<unsigned char> input;
    input.insert(input.end(), hwid.begin(), hwid.end());
    input.insert(input.end(), serial.begin(), serial.end());
    return Hash(MakeUCharSpan(input));
}

uint256 LoadIpHash()
{
    std::string ip = "127.0.0.1"; // fallback

#ifdef _WIN32
    // Initialize WinSock for inet_ntop and network adapters.
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2,2), &wsaData) != 0) {
        LogPrintf("PoF[IP]: WSAStartup failed\n");
    }

    ULONG bufferSize = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, NULL, NULL, &bufferSize);

    PIP_ADAPTER_ADDRESSES pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(bufferSize);

    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, NULL, pAddresses, &bufferSize) == NO_ERROR) {
        for (PIP_ADAPTER_ADDRESSES pCurr = pAddresses; pCurr != NULL; pCurr = pCurr->Next) {

            if (pCurr->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            if (pCurr->OperStatus != IfOperStatusUp) continue;

            for (PIP_ADAPTER_UNICAST_ADDRESS pUni = pCurr->FirstUnicastAddress;
                 pUni != NULL; pUni = pUni->Next) {

                if (pUni->Address.lpSockaddr->sa_family == AF_INET) {
                    sockaddr_in* sa_in = (sockaddr_in*)pUni->Address.lpSockaddr;

                    char str[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &(sa_in->sin_addr), str, INET_ADDRSTRLEN);

                    std::string candidate(str);
                    if (candidate != "127.0.0.1") {
                        ip = candidate;
                        break;
                    }
                }
            }
            if (ip != "127.0.0.1") break;
        }
    }

    free(pAddresses);
    WSACleanup();

#else
    // --- Linux implementation ---
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == 0) {
        for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr) continue;
            if (ifa->ifa_addr->sa_family == AF_INET) {
                void* addr_ptr = &((struct sockaddr_in*)ifa->ifa_addr)->sin_addr;
                char addr_buf[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, addr_ptr, addr_buf, sizeof(addr_buf));

                std::string candidate(addr_buf);
                if (candidate != "127.0.0.1") {
                    ip = candidate;
                    break;
                }
            }
        }
        freeifaddrs(ifaddr);
    }
#endif

    std::vector<unsigned char> bytes(ip.begin(), ip.end());
    LogPrintf("PoF[IP]: detected local address %s\n", ip);
    return Hash(bytes);
}

int NodePoFStateDB::LoadCounter()
{
    LOCK(m_mutex);
    int counter = 10;
    if (!g_pofdb->Read("counter", counter)) {
        LogPrintf("PoF[DB]: ⚠️ Counter not found in the database, using default value 10.\n");
    } else {
        LogPrintf("PoF[DB]: counter loaded from the database → %d\n", counter);
    }
    m_state.counter = counter;
    return counter;
}

std::string NodePoFStateDB::LoadSeedFromDB() const
{
    LOCK(m_mutex);
    if (!m_state.seed.empty()) return m_state.seed;

    std::string seed;
    if (g_pofdb->Read("dnvm_seed", seed)) {
        return seed;
    }
    return "";
}


uint64_t NodePoFStateDB::LoadNodeIdFromDB()
{
    if (!g_pofdb) {
        LogPrintf("PoF[DB]: ⚠️ g_pofdb is not initialized. Cannot read nodeId.\n");
        return 0;
    }

           // Try reading nodeId directly without the global lock.
    uint64_t nodeId = 0;
    if (!g_pofdb->Read("nodeId", nodeId)) {
        // Generate a new one only if none exists.
        uint256 hwid = LoadHWID();             // Accesses g_pofdb.
        std::string serial = LoadLocalSerial();// Accesses g_pofdb.
        std::string salt = LoadPoFSalt();      // Accesses g_pofdb.

        std::vector<unsigned char> input;
        input.insert(input.end(), hwid.begin(), hwid.end());
        input.insert(input.end(), serial.begin(), serial.end());
        input.insert(input.end(), salt.begin(), salt.end());

        uint256 fp = Hash(MakeUCharSpan(input));
        nodeId = FingerprintToId(fp);

        g_pofdb->Write("nodeId", nodeId);
        LogPrintf("PoF[DB]: nodeId derived from fingerprint and salt -> %llu\n",
                  static_cast<unsigned long long>(nodeId));
    } else {
        LogPrintf("PoF[DB]: nodeId loaded from the database -> %llu\n",
                  static_cast<unsigned long long>(nodeId));
    }

           // Synchronize the in-memory state under the mutex.
    {
        LOCK(m_mutex);
        m_state.nodeId = nodeId;
    }

    return nodeId;
}


std::string NodePoFStateDB::LoadPoFSalt()
{
    LOCK(m_mutex);

    if (!g_pofdb) {
        LogPrintf("PoF[DB]: ⚠️ g_pofdb is not initialized. Cannot read salt.\n");
        return "";
    }

           // Return it directly if it is already in memory.
    if (!m_state.salt.empty()) {
        return m_state.salt;
    }

    std::string salt;
    if (!g_pofdb->Read("pof_salt", salt)) {
        unsigned char rand_bytes[16];
        GetStrongRandBytes(rand_bytes);
        salt = HexStr(Span<const unsigned char>(rand_bytes, sizeof(rand_bytes)));

        g_pofdb->Write("pof_salt", salt);
        LogPrintf("PoF[DB]: New salt generated → %s\n", salt);
    } else {
        LogPrintf("PoF[DB]: Salt loaded from the database → %s\n", salt);
    }

           // Also store it in memory.
    m_state.salt = salt;
    return salt;
}



// ===================================================
// 🧬 SetSeed()
// ===================================================
void NodePoFStateDB::SetDNVMSeed(const std::string& seed)
{
    LOCK(m_mutex);
    m_state.seed = seed;
    g_pofdb->Write("dnvm_seed", seed);
    LogPrintf("PoF[DB]: seed updated → %s\n", seed);
}

// ===================================================
// SetSalt()
// ===================================================
void NodePoFStateDB::SetSalt(const std::string& salt)
{
    LOCK(m_mutex);
    m_state.salt = salt;
    g_pofdb->Write("dnvm_salt", salt);
    LogPrintf("PoF[DB]: salt updated → %s\n", salt);
}

bool NodePoFStateDB::SetLocalHSToken(const uint256& token, const uint256& salt, uint32_t hs_height)
{
    LOCK(m_mutex);
    m_state.zki_hs_token = token;
    m_state.zki_hs_salt = salt;
    m_state.zki_hs_height = hs_height;
    if (!g_pofdb) return false;
    g_pofdb->Write("zki_hs_token", token);
    g_pofdb->Write("zki_hs_salt", salt);
    g_pofdb->Write("zki_hs_height", hs_height);
    return true;
}

bool NodePoFStateDB::GetLocalHSToken(uint256& token, uint256& salt, uint32_t& hs_height) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    if (!g_pofdb->Read("zki_hs_token", token)) return false;
    if (!g_pofdb->Read("zki_hs_salt", salt)) return false;
    if (!g_pofdb->Read("zki_hs_height", hs_height)) return false;
    return true;
}

bool NodePoFStateDB::StoreHSToken(const uint256& token, int height)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = "zki_hs_" + token.ToString();
    return g_pofdb->Write(key, height);
}

bool NodePoFStateDB::GetHSTokenHeight(const uint256& token, int& height) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = "zki_hs_" + token.ToString();
    return g_pofdb->Read(key, height);
}

bool NodePoFStateDB::EraseHSToken(const uint256& token)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = "zki_hs_" + token.ToString();
    return g_pofdb->Erase(key);
}

bool NodePoFStateDB::MarkHSTokenUsed(const uint256& token, int height)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = "zki_hs_used_" + token.ToString();
    return g_pofdb->Write(key, height);
}

bool NodePoFStateDB::IsHSTokenUsed(const uint256& token) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = "zki_hs_used_" + token.ToString();
    int height = 0;
    return g_pofdb->Read(key, height);
}

bool NodePoFStateDB::UnmarkHSTokenUsed(const uint256& token)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = "zki_hs_used_" + token.ToString();
    return g_pofdb->Erase(key);
}

static std::string ZkiTrustKey(const uint256& zki_id)
{
    return "zki_ts_" + zki_id.ToString();
}

static std::string ZkiTrustUndoKey(const uint256& block_hash)
{
    return "zki_ts_undo_" + block_hash.ToString();
}

bool NodePoFStateDB::GetZkiTrustState(const uint256& zki_id, ZKITrustState& out) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = ZkiTrustKey(zki_id);
    if (!g_pofdb->Read(key, out)) {
        out = ZKITrustState{};
        return false;
    }
    return true;
}

bool NodePoFStateDB::SetZkiTrustState(const uint256& zki_id, const ZKITrustState& st)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = ZkiTrustKey(zki_id);
    return g_pofdb->Write(key, st);
}

bool NodePoFStateDB::EraseZkiTrustState(const uint256& zki_id)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = ZkiTrustKey(zki_id);
    return g_pofdb->Erase(key);
}

bool NodePoFStateDB::IsZkiBanned(const uint256& zki_id, int height) const
{
    ZKITrustState st;
    if (!GetZkiTrustState(zki_id, st)) {
        return false;
    }
    return st.ban_until > height;
}

bool NodePoFStateDB::WriteZkiTrustUndo(const uint256& block_hash, const ZKITrustUndo& undo)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = ZkiTrustUndoKey(block_hash);
    return g_pofdb->Write(key, undo);
}

bool NodePoFStateDB::ReadZkiTrustUndo(const uint256& block_hash, ZKITrustUndo& undo) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = ZkiTrustUndoKey(block_hash);
    return g_pofdb->Read(key, undo);
}

bool NodePoFStateDB::EraseZkiTrustUndo(const uint256& block_hash)
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;
    const std::string key = ZkiTrustUndoKey(block_hash);
    return g_pofdb->Erase(key);
}

// ===================================================
// 🔢 SetCounter()
// ===================================================
bool NodePoFStateDB::SetCounter(int counter)
{
    LOCK(m_mutex);
    m_state.counter = counter;
    bool success = g_pofdb->Write("counter", counter);
    LogPrintf("PoF[SetCounter]: counter updated → %d | m_state.counter=%d\n", counter, m_state.counter);

    return success;
}

int NodePoFStateDB::GetCounter() const
{
    LOCK(m_mutex);
    return m_state.counter;
}

bool NodePoFStateDB::StoreHostSet(uint32_t shard_epoch, const std::vector<CPubKey>& hosts)
{
    LOCK(m_mutex);
    if (!g_pofdb) {
        LogPrintf("PoF[DB]: ⚠️ g_pofdb is not initialized. Cannot write the host set.\n");
        return false;
    }
    const std::string key = "zki_hosts_" + std::to_string(shard_epoch);
    const bool ok = g_pofdb->Write(key, hosts);
    if (ok) {
        LogPrintf("ZKI[DB]: Host set stored (epoch=%u, hosts=%u)\n", shard_epoch, hosts.size());
    }
    return ok;
}

bool NodePoFStateDB::LoadHostSet(uint32_t shard_epoch, std::vector<CPubKey>& out) const
{
    LOCK(m_mutex);
    if (!g_pofdb) {
        LogPrintf("PoF[DB]: ⚠️ g_pofdb is not initialized. Cannot read the host set.\n");
        return false;
    }
    const std::string key = "zki_hosts_" + std::to_string(shard_epoch);
    if (!g_pofdb->Read(key, out)) return false;
    return !out.empty();
}

static uint32_t StorageReceiptEpoch(const StorageReceipt& receipt)
{
    return StorageEpochForHeight(static_cast<int>(receipt.sla_height));
}

static std::string StorageReceiptKeyById(const StorageReceipt& receipt, uint32_t epoch)
{
    return "srid|" + receipt.storage_id.ToString() + "|" + std::to_string(epoch) + "|" +
           receipt.storage_zki_root.ToString() + "|" + std::to_string(receipt.replica_index);
}

static std::string StorageReceiptKeyByNode(const StorageReceipt& receipt, uint32_t epoch)
{
    return "srnode|" + receipt.storage_zki_root.ToString() + "|" + std::to_string(epoch) + "|" +
           receipt.storage_id.ToString() + "|" + std::to_string(receipt.replica_index);
}

static std::string StorageReceiptKeyByEpoch(const StorageReceipt& receipt, uint32_t epoch)
{
    return "srepoch|" + std::to_string(epoch) + "|" + receipt.storage_id.ToString() + "|" +
           receipt.storage_zki_root.ToString() + "|" + std::to_string(receipt.replica_index);
}

static bool HasPrefix(const std::string& key, const std::string& prefix)
{
    return key.size() >= prefix.size() && key.compare(0, prefix.size(), prefix) == 0;
}

bool NodePoFStateDB::StoreStorageReceipt(const StorageReceipt& receipt)
{
    LOCK(m_mutex);
    if (!g_pofdb) {
        LogPrintf("PoF[DB]: ⚠️ g_pofdb is not initialized. Cannot write the storage receipt.\n");
        return false;
    }
    if (receipt.storage_id.IsNull() || receipt.storage_zki_root.IsNull()) {
        LogPrintf("PoF[DB]: ⚠️ invalid storage receipt (null storage_id or zk_root).\n");
        return false;
    }

    const uint32_t epoch = StorageReceiptEpoch(receipt);
    const std::string key_by_id = StorageReceiptKeyById(receipt, epoch);
    if (g_pofdb->Exists(key_by_id)) return false;

    CDBBatch batch(*g_pofdb);
    batch.Write(key_by_id, receipt);
    batch.Write(StorageReceiptKeyByNode(receipt, epoch), receipt);
    batch.Write(StorageReceiptKeyByEpoch(receipt, epoch), receipt);
    return g_pofdb->WriteBatch(batch);
}

bool NodePoFStateDB::GetStorageReceiptsById(const uint256& storage_id,
                                            std::vector<StorageReceipt>& out,
                                            std::optional<uint32_t> epoch) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;

    const std::string prefix = "srid|" + storage_id.ToString() + "|";
    auto it = g_pofdb->NewIterator();
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        std::string key;
        if (!it->GetKey(key)) break;
        if (!HasPrefix(key, prefix)) break;

        StorageReceipt receipt;
        if (!it->GetValue(receipt)) continue;
        if (epoch && StorageReceiptEpoch(receipt) != *epoch) continue;
        out.push_back(std::move(receipt));
    }
    return !out.empty();
}

bool NodePoFStateDB::GetStorageReceiptsByNode(const uint256& storage_zki_root,
                                              std::vector<StorageReceipt>& out,
                                              std::optional<uint32_t> epoch) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;

    const std::string prefix = "srnode|" + storage_zki_root.ToString() + "|";
    auto it = g_pofdb->NewIterator();
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        std::string key;
        if (!it->GetKey(key)) break;
        if (!HasPrefix(key, prefix)) break;

        StorageReceipt receipt;
        if (!it->GetValue(receipt)) continue;
        if (epoch && StorageReceiptEpoch(receipt) != *epoch) continue;
        out.push_back(std::move(receipt));
    }
    return !out.empty();
}

bool NodePoFStateDB::GetStorageReceiptsByEpoch(uint32_t epoch, std::vector<StorageReceipt>& out) const
{
    LOCK(m_mutex);
    if (!g_pofdb) return false;

    const std::string prefix = "srepoch|" + std::to_string(epoch) + "|";
    auto it = g_pofdb->NewIterator();
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        std::string key;
        if (!it->GetKey(key)) break;
        if (!HasPrefix(key, prefix)) break;

        StorageReceipt receipt;
        if (!it->GetValue(receipt)) continue;
        out.push_back(std::move(receipt));
    }
    return !out.empty();
}
