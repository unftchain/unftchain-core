// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// Copyright (c) 2025 The Utoshi Group (UNFTChain modifications)

#ifndef UNFTCOIN_POLICY_FEERATE_H
#define UNFTCOIN_POLICY_FEERATE_H

#include <consensus/amount.h>
#include <serialize.h>


#include <cstdint>
#include <string>
#include <type_traits>

const std::string CURRENCY_UNIT = "UNFTC"; // One formatted unit
const std::string CURRENCY_ATOM = "sat"; // One indivisible minimum value unit

/* Used to determine type of fee estimation requested */
enum class FeeEstimateMode {
    UNSET,        //!< Use default settings based on other criteria
    ECONOMICAL,   //!< Force estimateSmartFee to use non-conservative estimates
    CONSERVATIVE, //!< Force estimateSmartFee to use conservative estimates
    UNFTC_KVB,      //!< Use UNFTC/kvB fee rate unit
    SAT_VB,       //!< Use sat/vB fee rate unit
};

/**
 * Fee rate in utoshis per kilovirtualbyte: CAmount / kvB
 */
class CFeeRate
{
private:
    /** Fee rate in sat/kvB (utoshis per 1000 virtualbytes) */
    CAmount nUtoshisPerK;

public:
    /** Fee rate of 0 utoshis per kvB */
    CFeeRate() : nUtoshisPerK(0) { }
    template<std::integral I> // Disallow silent float -> int conversion
    explicit CFeeRate(const I _nUtoshisPerK): nUtoshisPerK(_nUtoshisPerK) {
    }

    /**
     * Construct a fee rate from a fee in utoshis and a vsize in vB.
     *
     * param@[in]   nFeePaid    The fee paid by a transaction, in utoshis
     * param@[in]   num_bytes   The vsize of a transaction, in vbytes
     */
    CFeeRate(const CAmount& nFeePaid, uint32_t num_bytes);

    /**
     * Return the fee in utoshis for the given vsize in vbytes.
     * If the calculated fee would have fractional utoshis, then the
     * returned fee will always be rounded up to the nearest utoshi.
     */
    CAmount GetFee(uint32_t num_bytes) const;

    /**
     * Return the fee in utoshis for a vsize of 1000 vbytes
     */
    CAmount GetFeePerK() const { return nUtoshisPerK; }
    friend bool operator<(const CFeeRate& a, const CFeeRate& b) { return a.nUtoshisPerK < b.nUtoshisPerK; }
    friend bool operator>(const CFeeRate& a, const CFeeRate& b) { return a.nUtoshisPerK > b.nUtoshisPerK; }
    friend bool operator==(const CFeeRate& a, const CFeeRate& b) { return a.nUtoshisPerK == b.nUtoshisPerK; }
    friend bool operator<=(const CFeeRate& a, const CFeeRate& b) { return a.nUtoshisPerK <= b.nUtoshisPerK; }
    friend bool operator>=(const CFeeRate& a, const CFeeRate& b) { return a.nUtoshisPerK >= b.nUtoshisPerK; }
    friend bool operator!=(const CFeeRate& a, const CFeeRate& b) { return a.nUtoshisPerK != b.nUtoshisPerK; }
    CFeeRate& operator+=(const CFeeRate& a) { nUtoshisPerK += a.nUtoshisPerK; return *this; }
    std::string ToString(const FeeEstimateMode& fee_estimate_mode = FeeEstimateMode::UNFTC_KVB) const;
    friend CFeeRate operator*(const CFeeRate& f, int a) { return CFeeRate(a * f.nUtoshisPerK); }
    friend CFeeRate operator*(int a, const CFeeRate& f) { return CFeeRate(a * f.nUtoshisPerK); }

    SERIALIZE_METHODS(CFeeRate, obj) { READWRITE(obj.nUtoshisPerK); }
};

#endif // UNFTCOIN_POLICY_FEERATE_H
