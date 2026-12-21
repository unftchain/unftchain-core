// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// Copyright (c) 2025 The Utoshi Group (UNFTChain modifications)

#ifndef UNFTCOIN_CONSENSUS_AMOUNT_H
#define UNFTCOIN_CONSENSUS_AMOUNT_H

#include <cstdint>

/** Amount in utoshis (Can be negative) */
typedef int64_t CAmount;

/** The amount of utoshis in one UNFTC. */
static constexpr CAmount COIN = 100000000;

/** No amount larger than this (in utoshi) is valid.
 *
 * Note that this constant is a consensus-critical money range sanity check.
 * */
static constexpr CAmount MAX_MONEY = 18000000 * COIN;
inline bool MoneyRange(const CAmount& nValue) { return (nValue >= 0 && nValue <= MAX_MONEY); }

#endif // UNFTCOIN_CONSENSUS_AMOUNT_H
