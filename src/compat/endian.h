// Copyright (c) 2014-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// Copyright (c) 2025 The Utoshi Group (UNFTChain modifications)

#ifndef UNFTCOIN_COMPAT_ENDIAN_H
#define UNFTCOIN_COMPAT_ENDIAN_H

#include <compat/byteswap.h>
#include <cstdint>

/*
 * Android NDK / libc++:
 * - std::endian cannot be used reliably.
 * - if constexpr with std::endian breaks the build.
 *
 * Solution:
 * - Detect endianness using compiler macros.
 * - Use a regular if; the compiler removes dead branches.
 */

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    #define UNFT_LITTLE_ENDIAN 1
#else
    #define UNFT_LITTLE_ENDIAN 0
#endif

namespace unft::compat {

constexpr inline bool is_little_endian() noexcept
{
#if UNFT_LITTLE_ENDIAN
    return true;
#else
    return false;
#endif
}

} // namespace unft::compat

// ---- 16 bits ----

inline BSWAP_CONSTEXPR uint16_t htobe16_internal(uint16_t v)
{
#if UNFT_LITTLE_ENDIAN
    return internal_bswap_16(v);
#else
    return v;
#endif
}

inline BSWAP_CONSTEXPR uint16_t htole16_internal(uint16_t v)
{
#if UNFT_LITTLE_ENDIAN
    return v;
#else
    return internal_bswap_16(v);
#endif
}

inline BSWAP_CONSTEXPR uint16_t be16toh_internal(uint16_t v)
{
#if UNFT_LITTLE_ENDIAN
    return internal_bswap_16(v);
#else
    return v;
#endif
}

inline BSWAP_CONSTEXPR uint16_t le16toh_internal(uint16_t v)
{
#if UNFT_LITTLE_ENDIAN
    return v;
#else
    return internal_bswap_16(v);
#endif
}

// ---- 32 bits ----

inline BSWAP_CONSTEXPR uint32_t htobe32_internal(uint32_t v)
{
#if UNFT_LITTLE_ENDIAN
    return internal_bswap_32(v);
#else
    return v;
#endif
}

inline BSWAP_CONSTEXPR uint32_t htole32_internal(uint32_t v)
{
#if UNFT_LITTLE_ENDIAN
    return v;
#else
    return internal_bswap_32(v);
#endif
}

inline BSWAP_CONSTEXPR uint32_t be32toh_internal(uint32_t v)
{
#if UNFT_LITTLE_ENDIAN
    return internal_bswap_32(v);
#else
    return v;
#endif
}

inline BSWAP_CONSTEXPR uint32_t le32toh_internal(uint32_t v)
{
#if UNFT_LITTLE_ENDIAN
    return v;
#else
    return internal_bswap_32(v);
#endif
}

// ---- 64 bits ----

inline BSWAP_CONSTEXPR uint64_t htobe64_internal(uint64_t v)
{
#if UNFT_LITTLE_ENDIAN
    return internal_bswap_64(v);
#else
    return v;
#endif
}

inline BSWAP_CONSTEXPR uint64_t htole64_internal(uint64_t v)
{
#if UNFT_LITTLE_ENDIAN
    return v;
#else
    return internal_bswap_64(v);
#endif
}

inline BSWAP_CONSTEXPR uint64_t be64toh_internal(uint64_t v)
{
#if UNFT_LITTLE_ENDIAN
    return internal_bswap_64(v);
#else
    return v;
#endif
}

inline BSWAP_CONSTEXPR uint64_t le64toh_internal(uint64_t v)
{
#if UNFT_LITTLE_ENDIAN
    return v;
#else
    return internal_bswap_64(v);
#endif
}

#endif // UNFTCOIN_COMPAT_ENDIAN_H
