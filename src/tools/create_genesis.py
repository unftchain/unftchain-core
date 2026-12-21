#!/usr/bin/env python3
# Minimal genesis miner (SHA256-only, stdlib only)

import argparse, time, hashlib, struct, binascii

def u32(x): return struct.pack("<I", x)
def u64(x): return struct.pack("<Q", x)
def dbl_sha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)

def make_scriptsig(psz):
    # Utoshi-style prefix: 04ffff001d0104 + [len push] + psz
    raw = b"\x04\xff\xff\x00\x1d\x01\x04"
    msg = psz.encode("utf-8")
    if len(msg) > 76:
        raw += b"\x4c" + bytes([len(msg)])
    else:
        raw += bytes([len(msg)])
    raw += msg
    return raw

def make_p2pk_script(pubkey_hex):
    pub = bytes.fromhex(pubkey_hex)
    # [0x41][65-byte pubkey][OP_CHECKSIG]
    if len(pub) != 65 or pub[0] != 0x04:
        raise SystemExit("Pubkey debe ser uncompressed (65 bytes, empieza por 0x04)")
    return b"\x41" + pub + b"\xac"

def build_coinbase_tx(psz_timestamp, pubkey_hex, value_sat):
    version = u32(1)
    n_inputs = varint(1)
    prevout = b"\x00" * 32 + u32(0xffffffff)
    script_sig = make_scriptsig(psz_timestamp)
    script_sig_len = varint(len(script_sig))
    sequence = u32(0xffffffff)

    n_outputs = varint(1)
    out_value = u64(value_sat)
    spk = make_p2pk_script(pubkey_hex)
    spk_len = varint(len(spk))
    locktime = u32(0)

    tx = (
        version +
        n_inputs + prevout + script_sig_len + script_sig + sequence +
        n_outputs + out_value + spk_len + spk +
        locktime
    )
    return tx

def bits_to_target(bits):
    # compact -> target
    exp = bits >> 24
    mant = bits & 0xFFFFFF
    if exp <= 3:
        target = mant >> (8 * (3 - exp))
    else:
        target = mant << (8 * (exp - 3))
    return target

def header(version, prevhash32, merkleroot32, ntime, bits, nonce):
    return (
        u32(version) +
        prevhash32 +           # 32 bytes prevhash (all zero for genesis)
        merkleroot32 +         # 32 bytes merkle root (raw)
        u32(ntime) +
        u32(bits) +
        u32(nonce)
    )

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-t", "--time", type=int, default=int(time.time()))
    ap.add_argument("-z", "--timestamp", type=str, required=True)
    ap.add_argument("-p", "--pubkey", type=str, required=True)
    ap.add_argument("-v", "--value", type=int, default=50_0000_0000)  # sats
    ap.add_argument("-b", "--bits", type=lambda s: int(s, 0), default=0x207fffff)  # accept 0x... or decimal
    ap.add_argument("-n", "--nonce", type=int, default=0)
    args = ap.parse_args()

    tx = build_coinbase_tx(args.timestamp, args.pubkey, args.value)
    tx_hash = dbl_sha(tx)  # 32 bytes
    merkle = tx_hash       # single-tx merkle

    print("algorithm: SHA256")
    print("merkle hash:", merkle[::-1].hex())   # visual big-endian
    print("pszTimestamp:", args.timestamp)
    print("pubkey:", args.pubkey)
    print("time:", args.time)
    print("bits:", hex(args.bits))

    prev = b"\x00" * 32
    tgt = bits_to_target(args.bits)
    n = args.nonce
    start = time.time()

    while True:
        hdr = header(1, prev, merkle, args.time, args.bits, n)
        h = dbl_sha(hdr)
        val = int.from_bytes(h[::-1], "big")
        if val < tgt:
            print("\n=== FOUND GENESIS ===")
            print("nonce:", n)
            print("genesis hash:", h[::-1].hex())
            print("merkle:", merkle[::-1].hex())
            print("time:", args.time)
            print("bits:", hex(args.bits))
            break
        n = (n + 1) & 0xffffffff
        if (n & 0xFFFFF) == 0:
            rate = (n - args.nonce) / max(1e-6, (time.time() - start))
            print(f"\r{int(rate)} H/s  nonce={n}", end="", flush=True)

if __name__ == "__main__":
    main()
