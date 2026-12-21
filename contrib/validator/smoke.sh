#!/usr/bin/env bash
# Test the public surfaces on a fresh, isolated regtest data directory.
set -euo pipefail
bin="$(cd "${1:?pass the build bin directory}" && pwd)"
run="$(mktemp -d)"
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
touch "$run/unftcoin.conf"
cli=("$bin/unftcoin-cli" -regtest "-datadir=$run" "-rpcport=$port" -rpcwaittimeout=10)
cleanup() {
  "${cli[@]}" stop >/dev/null 2>&1 || true
  for ((i=0; i<100; i++)); do
    [[ -e "$run/validator.pid" ]] || { rm -rf -- "$run"; return; }
    sleep 0.1
  done
  echo "Regtest shutdown did not finish. Data retained at $run" >&2
}
"$bin/unftcoind" -regtest "-datadir=$run" "-rpcport=$port" "-pid=$run/validator.pid" -daemonwait -server -listen=0 -connect=0 -dnsseed=0 -discover=0 -disablewallet
trap cleanup EXIT
"${cli[@]}" -rpcwait getblockchaininfo | python3 -c 'import sys,json; x=json.load(sys.stdin); assert x["chain"]=="regtest" and x["blocks"]==0'
"${cli[@]}" waitfornewblock 1 >/dev/null
"${cli[@]}" help get_epoch_summary >/dev/null
echo "Validator smoke passed: plain startup and public RPCs."
