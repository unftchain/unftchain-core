#!/usr/bin/env python3
"""Exercise the public validator against the isolated 40-block NFT regtest."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from decimal import Decimal
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest


def json_arg(value):
    return json.dumps(value, separators=(",", ":"), default=str)


class RPCError(RuntimeError):
    pass


class Node:
    def __init__(self, base, binaries, rpc_port, peer_port):
        self.base = base
        self.daemon = binaries / "unftcoind"
        self.cli = binaries / "unftcoin-cli"
        self.options = ["-regtest", f"-datadir={base}", f"-rpcport={rpc_port}"]
        self.peer_port = peer_port

    def start(self, stack, *options):
        self.base.mkdir(parents=True, exist_ok=True)
        process = subprocess.Popen(
            [self.daemon, *self.options, "-server", "-dnsseed=0", "-discover=0",
             "-listenonion=0", "-datacarriersize=512", "-persistmempool=0", *options],
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )

        def stop():
            if process.poll() is None:
                try:
                    self.call("stop")
                    process.wait(timeout=10)
                except (RPCError, subprocess.TimeoutExpired):
                    process.terminate()
                    process.wait(timeout=10)

        stack.callback(stop)
        wait_for(lambda: self.read("getblockcount") >= 0)
        return process

    def call(self, method, *args, wallet=False):
        flags = ["-rpcwallet=fixture"] if wallet else []
        result = subprocess.run(
            [self.cli, *self.options, *flags, method, *map(str, args)],
            text=True, capture_output=True, timeout=10,
        )
        if result.returncode:
            raise RPCError(f"{method}: {result.stderr.strip()}")
        return result.stdout.strip()

    def read(self, method, *args, wallet=False):
        return json.loads(self.call(method, *args, wallet=wallet), parse_float=Decimal)

    def tip(self):
        return self.call("getbestblockhash")


def wait_for(predicate, seconds=12):
    end = time.monotonic() + seconds
    last_error = None
    while time.monotonic() < end:
        try:
            if predicate():
                return
        except RPCError as error:
            last_error = error
        time.sleep(0.1)
    raise AssertionError(f"Condition not reached: {last_error or predicate}")


class ValidatorNFTIntegration(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(tempfile.mkdtemp(prefix="unft-nft-integration-"))
        print(f"Regtest logs: {self.root}", flush=True)
        with ExitStack() as ports:
            sockets = [ports.enter_context(socket.socket()) for _ in range(4)]
            for sock in sockets:
                sock.bind(("127.0.0.1", 0))
            peer, validator, miner_a, miner_b = (sock.getsockname()[1] for sock in sockets)
        self.validator = Node(self.root / "validator", CONFIG.validator_bin, validator, peer)
        self.miners = [
            Node(self.root / label, CONFIG.peer_miner_bin if label == "b" else CONFIG.miner_bin,
                 port, None)
            for label, port in (("a", miner_a), ("b", miner_b))
        ]
        wallet = self.validator.base / "regtest/wallets/fixture"
        wallet.mkdir(parents=True)
        shutil.copyfile(CONFIG.fixture / "a/regtest/wallets/fixture/wallet.dat", wallet / "wallet.dat")
        blocks = CONFIG.fixture / "regtest-blocks.dat"
        self.validator_options = (
            "-connect=0", f"-bind=127.0.0.1:{peer}", f"-port={peer}", "-wallet=fixture",
            "-debug=net",
        )
        self.validator_process = self.validator.start(
            self.stack, *self.validator_options, f"-loadblock={blocks}")
        wait_for(lambda: self.validator.read("getblockcount") == 40)
        expected_tip = "70de37a03dca771fc4703f5da086e0fb149eeefa19337bd44f2ca7c5020e7313"
        self.assertEqual(self.validator.tip(), expected_tip)
        for label, miner in zip(("a", "b"), self.miners):
            shutil.copytree(CONFIG.fixture / label / "regtest", miner.base / "regtest",
                            ignore=shutil.ignore_patterns(".cookie", ".lock", "*.pid"))
            use_test_attestation = CONFIG.test_attestation in (label, "both")
            mining_options = ("-haszki=1",) if use_test_attestation else ()
            miner.start(self.stack, "-listen=0", f"-connect=127.0.0.1:{peer}", "-blocksonly=1",
                        *mining_options)
            wait_for(lambda: miner.read("getconnectioncount") >= 1)
            self.assertEqual(miner.tip(), expected_tip)

        anchor = self.validator.call("getblockhash", 2)
        self.anchor_time = self.validator.read("getblockheader", anchor)["time"]
        self.issuer, self.owner = self.new_key()
        self.buyer_address, self.buyer = self.new_key()
        self.other_address, self.other = self.new_key()
        self.validator.read("rescanblockchain", 0, 40, wallet=True)
        self.fund = self.validator.read("listunspent", 36, wallet=True)
        self.assertGreaterEqual(len(self.fund), 2)

    def new_key(self):
        address = self.validator.call("getnewaddress", "", "bech32", wallet=True)
        pubkey = self.validator.read("getaddressinfo", address, wallet=True)["pubkey"]
        return address, pubkey[2:]

    def draft(self, coin, pay=None, fee=Decimal("0.001")):
        change = self.validator.call("getnewaddress", wallet=True)
        inputs = [{"txid": coin["txid"], "vout": coin["vout"], "sequence": 4294967293}]
        outputs = [{"data": "00"}]
        price = Decimal("1.0") if pay else Decimal(0)
        if pay:
            outputs.append({pay: str(price)})
        outputs.append({change: str(coin["amount"] - price - fee)})
        return self.validator.call("createrawtransaction", json_arg(inputs), json_arg(outputs))

    def sign(self, event):
        signed = self.validator.read("signrawtransactionwithwallet", event["hex"], wallet=True)
        self.assertTrue(signed["complete"], signed)
        return signed["hex"]

    def mint(self, coin):
        return self.validator.read(
            "createnftv2", self.draft(coin), 0, self.issuer, self.owner, "11" * 32, "22" * 32,
            wallet=True,
        )

    def transfer(self, coin, nft, recipient, fee=Decimal("0.001")):
        return self.validator.read(
            "transfernftv2", self.draft(coin, fee=fee), 0, nft, self.issuer, recipient, wallet=True,
        )

    def mine(self, raw, expected=True):
        previous = self.validator.tip()
        height = self.validator.read("getblockcount") + 1
        errors = []
        for offset in (1, 37):
            now = self.anchor_time + (height - 2) * 60 + offset
            for node in self.miners:
                node.call("setmocktime", now)
            for node in self.miners:
                if node.tip() != previous:
                    continue
                try:
                    node.call("sendrawtransaction", raw)
                    block_hash, = node.read("generatetoaddress", 1, self.buyer_address)
                except RPCError as error:
                    errors.append(str(error))
                    continue
                if expected:
                    wait_for(lambda: self.validator.tip() == block_hash)
                    for peer in self.miners:
                        if peer.tip() != block_hash:
                            peer.call("submitblock", node.call("getblock", block_hash, 0))
                        wait_for(lambda: peer.tip() == block_hash)
                else:
                    wait_for(lambda: any(t["hash"] == block_hash and t["status"] == "invalid"
                                         for t in self.validator.read("getchaintips")))
                    self.assertEqual(self.validator.tip(), previous)
                return block_hash
        self.fail(f"Miners did not produce block at {height}: {errors}")

    def confirmed_mint(self):
        event = self.mint(self.fund[0])
        self.mine(self.sign(event))
        nft = event["nft_id"]
        state = self.validator.read("getnftstatev2", nft)
        self.assertEqual(state["sequence"], 0)
        self.assertEqual(state["owner_key"], self.owner)
        return nft

    def restart_validator(self):
        self.validator.call("stop")
        self.assertEqual(self.validator_process.wait(timeout=10), 0)
        self.validator_process = self.validator.start(self.stack, *self.validator_options)

    def test_cadence_uses_block_two_anchor(self):
        for height in range(2, 41):
            with self.subTest(height=height):
                block_hash = self.validator.call("getblockhash", height)
                header = self.validator.read("getblockheader", block_hash)
                start = self.anchor_time + (height - 2) * 60
                self.assertEqual(header["cadence"], {
                    "slotStart": start,
                    "slotEnd": start + 60,
                    "fallbackTh": start + 36,
                    "source": "deterministic",
                })
                self.assertGreaterEqual(header["time"], start)
                self.assertLessEqual(header["time"], start + 60)

    def test_pof_refuses_early_mining_and_enforces_turn_before_fallback(self):
        tip = self.validator.tip()
        start = self.anchor_time + (41 - 2) * 60
        for offset, diagnostic in (
            (-1, "Minado RECHAZADO — demasiado temprano"),
            (35, "Intento RECHAZADO — Minero espera su turno"),
        ):
            for miner in self.miners:
                with self.subTest(offset=offset, miner=miner.base.name):
                    miner.call("setmocktime", start + offset)
                    log = miner.base / "regtest/debug.log"
                    previous_size = log.stat().st_size
                    with self.assertRaisesRegex(RPCError, "rechazo PoF"):
                        miner.read("generatetoaddress", 1, self.buyer_address)
                    with log.open("rb") as stream:
                        stream.seek(previous_size)
                        self.assertIn(diagnostic.encode(), stream.read())
                    self.assertEqual(miner.tip(), tip)
            self.assertEqual(self.validator.tip(), tip)

    def test_validator_accepts_block_at_fallback_threshold(self):
        height = 41
        start = self.anchor_time + (height - 2) * 60
        fallback = start + 36
        miner = self.miners[0]
        miner.call("setmocktime", fallback)
        block_hash, = miner.read("generatetoaddress", 1, self.buyer_address)
        wait_for(lambda: self.validator.tip() == block_hash)
        header = self.validator.read("getblockheader", block_hash)
        self.assertEqual(header["height"], height)
        self.assertEqual(header["time"], fallback)
        self.assertEqual(header["cadence"]["fallbackTh"], fallback)
        log = (self.validator.base / "regtest/debug.log").read_text()
        self.assertIn(f"BLOCK ACCEPTED via fallback (height={height} ts={fallback})", log)

    def competing_fallback_blocks(self):
        parent = self.validator.tip()
        miner_a, miner_b = self.miners
        fallback = self.anchor_time + (41 - 2) * 60 + 36
        for miner in self.miners:
            miner.call("setnetworkactive", "false")
            wait_for(lambda: miner.read("getconnectioncount") == 0)
            miner.call("setmocktime", fallback)
        with ThreadPoolExecutor(max_workers=2) as pool:
            mine_a = pool.submit(miner_a.read, "generatetoaddress", 1, self.buyer_address)
            mine_b = pool.submit(miner_b.read, "generatetoaddress", 1, self.other_address)
            hash_a, = mine_a.result()
            hash_b, = mine_b.result()
        self.assertNotEqual(hash_a, hash_b)
        header_a = miner_a.read("getblockheader", hash_a)
        header_b = miner_b.read("getblockheader", hash_b)
        for header in (header_a, header_b):
            self.assertEqual(header["height"], 41)
            self.assertEqual(header["previousblockhash"], parent)
            self.assertEqual(header["time"], fallback)
        self.assertEqual(header_a["chainwork"], header_b["chainwork"])

        for receiver, sender, block_hash in (
            (miner_a, miner_b, hash_b), (miner_b, miner_a, hash_a),
        ):
            result = receiver.call("submitblock", sender.call("getblock", block_hash, 0))
            self.assertIn(result, ("", "inconclusive"))
            self.assertEqual(receiver.read("getblock", block_hash)["confirmations"], -1)
        self.assertEqual(miner_a.tip(), hash_a)
        self.assertEqual(miner_b.tip(), hash_b)
        return hash_a, hash_b, fallback

    def test_simultaneous_miners_fork_then_validator_reorgs_to_more_work(self):
        miner_a, miner_b = self.miners
        hash_a, hash_b, fallback = self.competing_fallback_blocks()
        miner_a.call("setnetworkactive", "true")
        wait_for(lambda: self.validator.tip() == hash_a, seconds=30)
        miner_b.call("setnetworkactive", "true")
        wait_for(lambda: miner_b.read("getconnectioncount") >= 1)
        self.assertEqual(self.validator.tip(), hash_a)
        miner_b.call("setmocktime", fallback + 60)
        winner, = miner_b.read("generatetoaddress", 1, self.other_address)
        winner_header = miner_b.read("getblockheader", winner)
        self.assertEqual(winner_header["previousblockhash"], hash_b)
        work_a = self.validator.read("getblockheader", hash_a)["chainwork"]
        self.assertGreater(int(winner_header["chainwork"], 16), int(work_a, 16))
        wait_for(lambda: self.validator.tip() == winner, seconds=30)
        self.assertEqual(self.validator.call("getblockhash", 41), hash_b)
        self.assertEqual(self.validator.read("getblockheader", hash_a)["confirmations"], -1)

    def test_reconnect_with_premined_tip_waits_for_header_sync(self):
        miner_a, miner_b = self.miners
        hash_a, hash_b, fallback = self.competing_fallback_blocks()
        miner_a.call("setnetworkactive", "true")
        wait_for(lambda: self.validator.tip() == hash_a, seconds=30)
        peer_a, = self.validator.read("getpeerinfo")

        # B mines while disconnected, so no live announcement reaches the validator.
        miner_b.call("setmocktime", fallback + 60)
        winner, = miner_b.read("generatetoaddress", 1, self.other_address)
        self.assertEqual(miner_b.read("getblockheader", winner)["previousblockhash"], hash_b)
        miner_b.call("setnetworkactive", "true")
        wait_for(lambda: any(p["id"] != peer_a["id"] and p["startingheight"] == 42
                             for p in self.validator.read("getpeerinfo")))
        peer_b, = [p for p in self.validator.read("getpeerinfo") if p["id"] != peer_a["id"]]
        self.assertEqual(peer_b["startingheight"], 42)

        log = self.validator.base / "regtest/debug.log"
        request_b = re.compile(rf"initial getheaders .* to peer={peer_b['id']} \(")
        wait_for(lambda: f"NodeAnnounce: peer={peer_b['id']} roles=" in log.read_text())
        self.assertRegex(log.read_text(), rf"initial getheaders .* to peer={peer_a['id']} \(")
        self.assertEqual(self.validator.tip(), hash_a)
        with self.assertRaisesRegex(RPCError, "Block not found"):
            self.validator.read("getblockheader", winner)
        self.assertNotRegex(log.read_text(), request_b)

        # Make the headers recent relative to the validator, keeping both peers connected.
        self.validator.call("setmocktime", fallback + 60)
        wait_for(lambda: request_b.search(log.read_text()))
        wait_for(lambda: self.validator.tip() == winner, seconds=30)
        self.assertEqual(self.validator.call("getblockhash", 41), hash_b)
        self.assertEqual(self.validator.read("getblockheader", hash_a)["confirmations"], -1)
        self.assertEqual({p["id"] for p in self.validator.read("getpeerinfo")},
                         {peer_a["id"], peer_b["id"]})

    def test_pof_loser_counter_after_reorg_without_iaan(self):
        miner_a, miner_b = self.miners

        def counters():
            return [miner.read("getpofstate")["counter"] for miner in self.miners]

        # The common fallback block ends the previous IAAN cycle.
        fallback_41 = self.anchor_time + (41 - 2) * 60 + 36
        for miner in self.miners:
            miner.call("setmocktime", fallback_41)
        common, = miner_a.read("generatetoaddress", 1, self.buyer_address)
        wait_for(lambda: self.validator.tip() == common)
        if miner_b.tip() != common:
            miner_b.call("submitblock", miner_a.call("getblock", common, 0))
        wait_for(lambda: miner_b.tip() == common)
        self.assertTrue(self.validator.read("getblockheader", common)["iaan_trigger"])
        before = counters()
        self.assertEqual(before, [0, 0])

        # Keep each producer on its own branch while both mine in the regular slot.
        normal_42 = self.anchor_time + (42 - 2) * 60 + 1
        for miner in self.miners:
            miner.call("setnetworkactive", "false")
            wait_for(lambda: miner.read("getconnectioncount") == 0)
            miner.call("setmocktime", normal_42)
        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(miner_a.read, "generatetoaddress", 1, self.buyer_address)
            b = pool.submit(miner_b.read, "generatetoaddress", 1, self.other_address)
            hash_a, = a.result()
            hash_b, = b.result()
        self.assertNotEqual(hash_a, hash_b)
        headers = [m.read("getblockheader", h) for m, h in zip(self.miners, (hash_a, hash_b))]
        for header in headers:
            self.assertEqual(header["height"], 42)
            self.assertEqual(header["previousblockhash"], common)
            self.assertEqual(header["time"], normal_42)
            self.assertFalse(header["iaan_trigger"])
        self.assertEqual(headers[0]["chainwork"], headers[1]["chainwork"])
        after_mining = counters()
        self.assertEqual(after_mining, [1, 1])

        miner_a.call("setnetworkactive", "true")
        wait_for(lambda: self.validator.tip() == hash_a, seconds=30)
        fallback_43 = self.anchor_time + (43 - 2) * 60 + 36
        self.validator.call("setmocktime", fallback_43)
        miner_b.call("setnetworkactive", "true")
        wait_for(lambda: any(p["startingheight"] >= 42 for p in miner_b.read("getpeerinfo")))
        miner_b.call("setmocktime", fallback_43)
        winner, = miner_b.read("generatetoaddress", 1, self.other_address)
        winner_header = miner_b.read("getblockheader", winner)
        self.assertEqual(winner_header["previousblockhash"], hash_b)
        self.assertFalse(winner_header["iaan_trigger"])
        wait_for(lambda: self.validator.tip() == winner, seconds=30)
        if miner_a.tip() != winner:
            miner_a.call("setmocktime", fallback_43)
            miner_a.call("submitblock", miner_b.call("getblock", hash_b, 0))
            miner_a.call("submitblock", miner_b.call("getblock", winner, 0))
        wait_for(lambda: miner_a.tip() == winner)
        self.assertEqual(miner_a.read("getblockheader", hash_a)["confirmations"], -1)
        after_reorg = counters()
        print(f"PoF counters (A, B): {before} -> {after_mining} -> {after_reorg}", flush=True)
        self.assertEqual(after_reorg, [0, 1] if CONFIG.expect_pof_recovery else [1, 1])
        if CONFIG.expect_pof_recovery:
            normal_44 = self.anchor_time + (44 - 2) * 60 + 1
            self.validator.call("setmocktime", normal_44)
            miner_a.call("setmocktime", normal_44)
            recovered, = miner_a.read("generatetoaddress", 1, self.buyer_address)
            wait_for(lambda: self.validator.tip() == recovered)
            header = self.validator.read("getblockheader", recovered)
            self.assertEqual(header["height"], 44)
            self.assertEqual(header["previousblockhash"], winner)
            self.assertLess(header["time"], header["cadence"]["fallbackTh"])
            self.assertFalse(header["iaan_trigger"])
            self.assertEqual(counters(), [1, 1])
            print(f"Validator accepted recovered producer A at height 44: {recovered}", flush=True)

    def test_restart_preserves_nft_state_and_reconsider_restores_transfer(self):
        nft = self.confirmed_mint()
        mint_tip = self.validator.tip()
        mint_state = self.validator.read("getnftstatev2", nft)
        transfer = self.transfer(self.fund[1], nft, self.buyer)
        transfer_tip = self.mine(self.sign(transfer))
        transfer_state = self.validator.read("getnftstatev2", nft)
        self.assertEqual(transfer_state["owner_key"], self.buyer)
        self.assertEqual(transfer_state["sequence"], 1)

        self.restart_validator()
        self.assertEqual(self.validator.tip(), transfer_tip)
        self.assertEqual(self.validator.read("getnftstatev2", nft), transfer_state)

        self.validator.call("invalidateblock", transfer_tip)
        self.assertEqual(self.validator.tip(), mint_tip)
        self.restart_validator()
        self.assertEqual(self.validator.tip(), mint_tip)
        self.assertEqual(self.validator.read("getnftstatev2", nft), mint_state)

        self.validator.call("reconsiderblock", transfer_tip)
        wait_for(lambda: self.validator.tip() == transfer_tip)
        self.assertEqual(self.validator.read("getnftstatev2", nft), transfer_state)

    def test_connectblock_commits_and_rejects_duplicate_mint(self):
        nft = self.confirmed_mint()
        duplicate = self.mint(self.fund[1])
        self.assertEqual(duplicate["nft_id"], nft)
        self.mine(self.sign(duplicate), expected=False)
        self.assertEqual(self.validator.read("getnftstatev2", nft)["sequence"], 0)

    def test_reorg_restores_owner_and_accepts_competing_transfer(self):
        nft = self.confirmed_mint()
        transfer = self.transfer(self.fund[1], nft, self.buyer)
        competing = self.transfer(self.fund[1], nft, self.other, fee=Decimal("0.003"))
        removed = self.mine(self.sign(transfer))
        self.assertEqual(self.validator.read("getnftstatev2", nft)["owner_key"], self.buyer)
        for node in (self.validator, *self.miners):
            node.call("invalidateblock", removed)
        self.assertEqual(self.validator.read("getnftstatev2", nft)["owner_key"], self.owner)
        self.mine(self.sign(competing))
        self.assertEqual(self.validator.read("getnftstatev2", nft)["owner_key"], self.other)

    def test_connectblock_accepts_atomic_sale_with_exact_unft_payment(self):
        nft = self.confirmed_mint()
        with self.assertRaisesRegex(RPCError, "must pay exactly"):
            self.validator.read(
                "salenftv2", self.draft(self.fund[1], self.issuer), 0, nft, self.issuer,
                self.buyer, "1.01", 1, 50, wallet=True,
            )
        sale = self.validator.read(
            "salenftv2", self.draft(self.fund[1], self.issuer), 0, nft, self.issuer,
            self.buyer, "1.0", 1, 50, wallet=True,
        )
        raw = self.sign(sale)
        tx = self.validator.read("decoderawtransaction", raw)
        self.assertEqual(tx["vout"][1]["value"], Decimal("1.0"))
        removed = self.mine(raw)
        self.assertEqual(self.validator.read("getnftstatev2", nft)["owner_key"], self.buyer)
        self.validator.call("invalidateblock", removed)
        self.assertEqual(self.validator.read("getnftstatev2", nft)["owner_key"], self.owner)
        self.assertIn(tx["txid"], self.validator.read("getrawmempool"))

    def test_mempool_reserves_one_pending_transition_per_nft(self):
        self.assertGreaterEqual(len(self.fund), 3)
        nft = self.confirmed_mint()
        first = self.sign(self.transfer(self.fund[1], nft, self.buyer))
        competing = self.sign(self.transfer(self.fund[2], nft, self.other))
        txid = self.validator.call("sendrawtransaction", first)
        result = self.validator.read("testmempoolaccept", json_arg([competing]))[0]
        self.assertFalse(result["allowed"], result)
        self.assertIn("nft", result["reject-reason"].lower())
        self.assertIn(txid, self.validator.read("getrawmempool"))
        replacement = self.sign(self.transfer(self.fund[1], nft, self.buyer, fee=Decimal("0.003")))
        replacement_id = self.validator.call("sendrawtransaction", replacement)
        pending = self.validator.read("getrawmempool")
        self.assertIn(replacement_id, pending)
        self.assertNotIn(txid, pending)
        self.mine(competing)
        self.assertNotIn(replacement_id, self.validator.read("getrawmempool"))
        self.assertEqual(self.validator.read("getnftstatev2", nft)["owner_key"], self.other)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--validator-bin", type=Path, required=True)
    parser.add_argument("--miner-bin", type=Path, required=True)
    parser.add_argument("--peer-miner-bin", type=Path, help="Optional compatible producer for node B.")
    parser.add_argument("--test-attestation", choices=("a", "b", "both"),
                        help="Enable the producer's test-only ZKI attestation in regtest.")
    parser.add_argument("--expect-pof-recovery", action="store_true",
                        help="Check that a patched producer recovers its turn, using test-only ZKI in regtest.")
    CONFIG, unittest_args = parser.parse_known_args()
    CONFIG.fixture = CONFIG.fixture.resolve()
    CONFIG.validator_bin = CONFIG.validator_bin.resolve()
    CONFIG.miner_bin = CONFIG.miner_bin.resolve()
    CONFIG.peer_miner_bin = (CONFIG.peer_miner_bin or CONFIG.miner_bin).resolve()
    unittest.main(argv=[__file__, *unittest_args])
