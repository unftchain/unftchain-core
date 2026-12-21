#!/usr/bin/env python3
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from decimal import Decimal
import json
from pathlib import Path
import shutil
import socket
import tempfile
import time

from nft_integration import Node, wait_for

parser = argparse.ArgumentParser()
parser.add_argument("--fixture", type=Path, required=True)
parser.add_argument("--miner-bin", type=Path, required=True)
parser.add_argument("--validator-bin", type=Path, required=True)
parser.add_argument("--mode", choices=("payment", "nft", "wallet", "wallet-reopen"), required=True)
args = parser.parse_args()
size = 20
wallet_mode = args.mode in ("wallet", "wallet-reopen")


def allocate_ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


root = Path(tempfile.mkdtemp(prefix=f"unft-cluster-relay-{args.mode}-"))
print(f"Cluster logs: {root}", flush=True)
ports = allocate_ports(size + 4)
miners = [Node(root / label, args.miner_bin, ports[i], ports[i + 2])
          for i, label in enumerate(("a", "b"))]
validators = [Node(root / f"v{i:02}", args.validator_bin, port, None)
              for i, port in enumerate(ports[4:])]
cache = ("-dbcache=16", "-par=1", "-maxmempool=10")
if args.mode == "wallet":
    # Keep test peers connected across the simulated 37-hour wallet timer advance.
    cache += ("-peertimeout=200000",)
half = size // 2
with ExitStack() as stack, ThreadPoolExecutor(max_workers=12) as pool:
    for label, miner in zip(("a", "b"), miners):
        shutil.copytree(args.fixture / label / "regtest", miner.base / "regtest",
                        ignore=shutil.ignore_patterns(".cookie", ".lock", "*.pid"))
        miner_wallet = ("-walletbroadcast=0",) if wallet_mode else ()
        miner.start(stack, *cache, *miner_wallet, "-connect=0", "-debug=net", "-debug=mempool",
                    f"-port={miner.peer_port}", f"-bind=127.0.0.1:{miner.peer_port}", "-wallet=fixture")
    a, b = miners
    expected_tip = a.tip()
    assert b.tip() == expected_tip and a.read("getblockcount") == 40
    anchor = a.read("getblockheader", a.call("getblockhash", 2))["time"]
    fallback = anchor + 39 * 60 + 36
    for miner in miners:
        miner.call("setmocktime", fallback)
    addresses = [miner.call("getnewaddress", wallet=True) for miner in miners]
    blocks = args.fixture / "regtest-blocks.dat"

    def start_validator(item):
        i, validator = item
        wallet = ("-disablewallet",)
        if i == 0 and (args.mode == "nft" or wallet_mode):
            path = validator.base / "regtest/wallets/fixture"
            path.mkdir(parents=True)
            shutil.copyfile(args.fixture / "a/regtest/wallets/fixture/wallet.dat", path / "wallet.dat")
            wallet = ("-wallet=fixture",)
        # Start with P2P isolated. Connect only to the assigned miner after import.
        validator.start(stack, *cache, *wallet, "-listen=0",
                        "-connect=0", "-debug=net", "-debug=mempool", f"-mocktime={fallback}",
                        f"-loadblock={blocks}")
        wait_for(lambda: validator.tip() == expected_tip)
        assigned = a if i < half else b
        validator.call("addnode", f"127.0.0.1:{assigned.peer_port}", "add")
        wait_for(lambda: validator.read("getconnectioncount") >= 1)

    list(pool.map(start_validator, enumerate(validators)))
    a.read("rescanblockchain", 0, 40, wallet=True)
    coins = a.read("listunspent", 36, wallet=True)
    assert len(coins) >= 2
    assert all(not n.read("getblockchaininfo")["initialblockdownload"] for n in validators)
    fork_height = 41
    nft_id = None
    next_owner = None
    signing_node = validators[0] if args.mode == "nft" or wallet_mode else a
    wallet_states = {}
    if wallet_mode:
        signing_node.read("rescanblockchain", 0, 40, wallet=True)

    def draft(coin, address, nft=False):
        txin = [{"txid": coin["txid"], "vout": coin["vout"]}]
        txout = [{address: str(coin["amount"] - Decimal("0.001"))}]
        if nft:
            txout.insert(0, {"data": "00"})
        return signing_node.call("createrawtransaction", json.dumps(txin), json.dumps(txout))

    def sign(raw):
        signed = signing_node.read("signrawtransactionwithwallet", raw, wallet=True)
        assert signed["complete"], signed
        return signed["hex"]

    if args.mode == "nft":
        assert len(coins) >= 3
        signing_node.read("rescanblockchain", 0, 40, wallet=True)
        issuer = signing_node.call("getnewaddress", "", "bech32", wallet=True)
        owner = signing_node.read("getaddressinfo", issuer, wallet=True)["pubkey"][2:]
        recipient = signing_node.call("getnewaddress", "", "bech32", wallet=True)
        next_owner = signing_node.read("getaddressinfo", recipient, wallet=True)["pubkey"][2:]
        mint = signing_node.read("createnftv2", draft(coins[0], addresses[0], nft=True),
                                 0, issuer, owner, "11" * 32, "33" * 32, wallet=True)
        nft_id = mint["nft_id"]
        a.call("sendrawtransaction", sign(mint["hex"]))
        for miner in miners:
            miner.call("setmocktime", fallback)
        common, = a.read("generatetoaddress", 1, addresses[0])
        b.call("submitblock", a.call("getblock", common, 0))
        list(pool.map(lambda node: wait_for(lambda: node.tip() == common), validators))
        assert signing_node.read("getnftstatev2", nft_id)["owner_key"] == owner
        expected_tip = common
        fork_height += 1
        fallback += 60
        coins = coins[1:]

    txids = []
    signed_txs = []
    for i, (miner, coin, address) in enumerate(zip(miners, coins, addresses)):
        if i == 0 and wallet_mode:
            outputs = json.dumps({address: "1.0"})
            options = json.dumps({
                "inputs": [{"txid": coin["txid"], "vout": coin["vout"]}],
                "add_inputs": False,
            })
            payment = signing_node.read("send", outputs, "null", "unset", "25", options, wallet=True)
            assert payment["complete"], payment
            txid = payment["txid"]
            state = signing_node.read("gettransaction", txid, wallet=True)
            assert state["confirmations"] == 0
            signed_txs.append(state["hex"])
            txids.append(txid)
            # Advance the simulated relay timers until the originator reaches miner A.
            for offset in range(1, 21):
                if txid in a.read("getrawmempool"):
                    break
                a.call("setmocktime", fallback + offset)
                signing_node.call("setmocktime", fallback + offset)
                time.sleep(0.25)
            assert txid in a.read("getrawmempool")
            continue
        raw = draft(coin, address, nft=i == 0 and bool(nft_id))
        if i == 0 and nft_id:
            raw = signing_node.read("transfernftv2", raw, 0, nft_id, issuer,
                                    next_owner, wallet=True)["hex"]
        signed = sign(raw)
        signed_txs.append(signed)
        txids.append(miner.call("sendrawtransaction", signed))
    tx_a, tx_b = txids
    assert tx_a != tx_b
    for miner in miners:
        miner.call("setmocktime", fallback)
    split_start = time.monotonic()
    candidates = [pool.submit(m.call, "generatetoaddress", 1, address)
                  for m, address in zip(miners, addresses)]
    branch_a, branch_b = (json.loads(candidate.result())[0] for candidate in candidates)
    assert branch_a != branch_b
    headers = [m.read("getblockheader", tip) for m, tip in zip(miners, (branch_a, branch_b))]
    assert all(h["height"] == fork_height and h["previousblockhash"] == expected_tip and
               h["time"] == fallback for h in headers)
    assert headers[0]["chainwork"] == headers[1]["chainwork"]
    assert tx_a in a.read("getblock", branch_a)["tx"]
    assert tx_b in b.read("getblock", branch_b)["tx"]
    assert tx_b not in a.read("getblock", branch_a)["tx"]
    assert tx_a not in b.read("getblock", branch_b)["tx"]

    def check_split(item):
        i, node = item
        tip, tx = (branch_a, tx_a) if i < half else (branch_b, tx_b)
        wait_for(lambda: node.tip() == tip, seconds=30)
        assert tx in node.read("getblock", tip)["tx"]
        assert tx not in node.read("getrawmempool")

    list(pool.map(check_split, enumerate(validators)))
    if wallet_mode:
        state = signing_node.read("gettransaction", tx_a, wallet=True)
        assert state["confirmations"] == 1
        wallet_states["before_reorg"] = state["confirmations"]
    split_confirmed = time.monotonic()
    print(f"Split confirmed: {half} validators per branch", flush=True)
    list(pool.map(lambda node: node.call("setmocktime", fallback + 60), validators))
    b.call("setmocktime", fallback + 60)
    winner, = b.read("generatetoaddress", 1, addresses[1])
    assert b.read("getblockheader", winner)["previousblockhash"] == branch_b
    list(pool.map(lambda node: wait_for(lambda: node.tip() == winner), validators[half:]))
    time.sleep(5)
    assert all(node.tip() == branch_a for node in validators[:half])
    if wallet_mode:
        # A transaction must already be five minutes old when the wallet sees a new tip.
        signing_node.call("setmocktime", fallback + 6 * 60)

    healing = time.monotonic()

    def heal(node):
        start = time.monotonic()
        node.call("addnode", f"127.0.0.1:{b.peer_port}", "onetry")
        wait_for(lambda: node.tip() == winner, seconds=30)
        observed = time.monotonic()
        assert node.call("getblockhash", fork_height) == branch_b
        assert node.read("getblockheader", branch_a)["confirmations"] == -1
        return {
            "node": node.base.name,
            "since_own_reconnect_s": round(observed - start, 3),
            "since_heal_start_s": round(observed - healing, 3),
        }

    results = list(pool.map(heal, validators[:half]))
    assert all(node.tip() == winner for node in validators)
    end = time.monotonic()
    def transaction_state(node):
        winning_block = node.read("getblock", branch_b)
        pool_tx = set(node.read("getrawmempool"))
        assert winning_block["confirmations"] == 2 and tx_b in winning_block["tx"]
        assert tx_b not in pool_tx
        return tx_a in pool_tx

    before = list(pool.map(transaction_state, validators))
    assert all(before[:half]), before
    if wallet_mode:
        state = signing_node.read("gettransaction", tx_a, wallet=True)
        assert state["confirmations"] == 0 and state["trusted"]
        assert not state.get("walletconflicts") and not state.get("mempoolconflicts")
        assert all(not detail.get("abandoned") for detail in state["details"])
        wallet_states["after_reorg"] = state["confirmations"]
    if nft_id:
        assert signing_node.read("getnftstatev2", nft_id)["owner_key"] == owner
    wtxid = a.read("decoderawtransaction", signed_txs[0])["hash"]
    nodes = [*miners, *validators]
    log_paths = {node.base.name: node.base / "regtest/debug.log" for node in nodes}

    def mark_logs():
        return {name: path.stat().st_size for name, path in log_paths.items()}

    def record_messages(start, filename):
        counts = {"INV_target": 0, "GETDATA_target": 0, "TX_wire": 0, "TX_accepted_target": 0}
        with (root / filename).open("w") as evidence:
            for name, path in log_paths.items():
                with path.open("rb") as stream:
                    stream.seek(start[name])
                    for line in stream.read().decode(errors="replace").splitlines():
                        if tx_a in line or wtxid in line:
                            if "got inv:" in line:
                                counts["INV_target"] += 1
                            elif "received getdata for:" in line:
                                counts["GETDATA_target"] += 1
                            elif "AcceptToMemoryPool:" in line and "accepted" in line:
                                counts["TX_accepted_target"] += 1
                            evidence.write(f"{name} {line}\n")
                        elif ("received: tx (" in line or "sending tx (" in line or
                              "ResubmitWalletTransactions: resubmit" in line):
                            if "ResubmitWalletTransactions: resubmit" in line:
                                evidence.write(f"{name} {line}\n")
                                continue
                            counts["TX_wire"] += 1
                            evidence.write(f"{name} {line}\n")
        return counts

    relay_start = time.monotonic()
    relay_base = fallback + (6 * 60 if wallet_mode else 60)

    def mempool_observation(window, filename):
        marks = mark_logs()
        start = time.monotonic()
        while True:
            states = list(pool.map(transaction_state, validators))
            tx_at_miner = tx_a in b.read("getrawmempool")
            elapsed = time.monotonic() - start
            if (all(states) and tx_at_miner) or elapsed >= window:
                break
            # Unfreeze relay timers while keeping all clocks in the regtest timeline.
            now = relay_base + int(time.monotonic() - relay_start)
            list(pool.map(lambda n: n.call("setmocktime", now), nodes))
            time.sleep(0.5)
        return {
            "elapsed_s": round(elapsed, 2),
            "at_a_validators": sum(states[:half]),
            "at_b_validators": sum(states[half:]),
            "at_miner_b": tx_at_miner,
            "network_log_counts": record_messages(marks, filename),
        }

    if args.mode == "wallet-reopen":
        before_reopen = mark_logs()
        peer_ids = {peer["id"] for peer in signing_node.read("getpeerinfo")}
        signing_node.call("unloadwallet", "fixture")
        assert "fixture" not in signing_node.read("listwallets")
        assert signing_node.read("loadwallet", "fixture")["name"] == "fixture"
        assert "fixture" in signing_node.read("listwallets")
        assert {peer["id"] for peer in signing_node.read("getpeerinfo")} == peer_ids
        state = signing_node.read("gettransaction", tx_a, wallet=True)
        assert state["confirmations"] == 0 and not state.get("walletconflicts")
        assert all(not detail.get("abandoned") for detail in state["details"])
        assert tx_a in signing_node.read("getrawmempool")
        wallet_states["after_reopen"] = state["confirmations"]
    print("Observing automatic relay for up to 120 seconds", flush=True)
    automatic = mempool_observation(120, "automatic-relay.log")
    if args.mode == "wallet-reopen":
        automatic["network_log_counts"] = record_messages(before_reopen, "automatic-relay.log")
        state = signing_node.read("gettransaction", tx_a, wallet=True)
        assert state["confirmations"] == 0 and tx_a in signing_node.read("getrawmempool")
        wallet_states["after_observation"] = state["confirmations"]
        assert automatic["at_a_validators"] == half, automatic
        assert automatic["at_b_validators"] == 0 and not automatic["at_miner_b"], automatic
    print(f"Automatic relay: {automatic}", flush=True)
    sample = validators[half]
    manual = None
    wallet_relay = None
    if args.mode == "wallet":
        assert automatic["at_b_validators"] == 0 and not automatic["at_miner_b"], automatic
        marks = mark_logs()
        relay_base += 37 * 3600
        now = relay_base + int(time.monotonic() - relay_start)
        list(pool.map(lambda n: n.call("setmocktime", now), nodes))
        signing_node.call("mockscheduler", 60)
        wallet_relay = mempool_observation(45, "wallet-rebroadcast.log")
        wallet_relay["network_log_counts"] = record_messages(marks, "wallet-rebroadcast.log")
        wallet_log = (root / "wallet-rebroadcast.log").read_text()
        assert f"Submitting wtx {tx_a} to mempool for relay" in wallet_log
        assert "ResubmitWalletTransactions: resubmit" in wallet_log
        assert wallet_relay["at_a_validators"] == half and wallet_relay["at_b_validators"] == half
        assert wallet_relay["at_miner_b"], wallet_relay
        print(f"Scheduled wallet relay: {wallet_relay}", flush=True)
    elif args.mode != "wallet-reopen" and automatic["at_b_validators"] < half:
        # Select a B-side node that has not already received the transaction.
        sample = next(node for node in validators[half:] if not transaction_state(node))
        acceptance = sample.read("testmempoolaccept", json.dumps([signed_txs[0]]))[0]
        assert acceptance["allowed"], acceptance
        marks = mark_logs()
        assert sample.call("sendrawtransaction", signed_txs[0]) == tx_a
        manual = mempool_observation(45, "post-rebroadcast.log")
        manual["origin"] = sample.base.name
        manual["network_log_counts"] = record_messages(marks, "post-rebroadcast.log")
        print(f"Manual relay: {manual}", flush=True)

    propagation = wallet_relay or manual or automatic
    confirmation = None
    if propagation["at_miner_b"]:
        b.call("setmocktime", fallback + 120)
        block, = b.read("generatetoaddress", 1, addresses[1])
        list(pool.map(lambda node: wait_for(lambda: node.tip() == block), validators))
        for node in validators:
            assert tx_a in node.read("getblock", block)["tx"]
            assert tx_a not in node.read("getrawmempool")
        if nft_id:
            assert signing_node.read("getnftstatev2", nft_id)["owner_key"] == next_owner
        if args.mode == "wallet":
            state = signing_node.read("gettransaction", tx_a, wallet=True)
            assert state["confirmations"] == 1 and state["blockhash"] == block
            wallet_states["after_reconfirmation"] = state["confirmations"]
        confirmation = {"height": fork_height + 2, "block": block, "validators": size}
    print(json.dumps({
        "validators": size, "split": [half, half], "reorg_height": fork_height + 1,
        "mode": args.mode, "tx_a": tx_a, "tx_b": tx_b,
        "tx_b_confirmed": size, "nft_id": nft_id,
        "tx_a_in_mempool_after_reorg": [sum(before[:half]), sum(before[half:])],
        "automatic": automatic, "manual": manual, "confirmation": confirmation,
        "wallet_states": wallet_states, "scheduled_wallet_relay": wallet_relay,
        "branch_a": branch_a, "branch_b": branch_b, "winner": winner,
        "all_converged": len(validators),
        "split_observed_before_heal_s": round(healing - split_confirmed, 3),
        "convergence_after_heal_s": max(r["since_heal_start_s"] for r in results),
        "elapsed_since_simultaneous_mining_s": round(end - split_start, 3),
        "reorgs": results,
    }, indent=2, default=str), flush=True)
