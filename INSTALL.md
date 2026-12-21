# Build Validator V2 on Debian 12

These instructions target Debian 12 amd64.

```sh
sudo apt-get update
sudo apt-get install build-essential cmake libboost-dev libevent-dev libsqlite3-dev ninja-build pkg-config python3
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DWITH_CCACHE=OFF -DBUILD_VALIDATOR_TESTS=ON
cmake --build build --parallel 2 --target unftcoind unftcoin-cli validator_nft_tests
ctest --test-dir build --output-on-failure
bash contrib/validator/smoke.sh build/bin
```

The executables are `build/bin/unftcoind` and `build/bin/unftcoin-cli`. The Debian package has dynamic dependencies on Debian's C and C++ runtime, libevent and SQLite. Use `ldd unftcoind` to check the runtime libraries on the destination host.

| Network | P2P | Local JSON-RPC |
|---|---:|---:|
| Mainnet | 35443 | 35453 |
| Testnet4 | 35243 | 35253 |
| Regtest | 18444 | 18443 |

A node that only validates and relays can start with `unftcoind -disablewallet`. JSON-RPC remains authenticated and should stay on loopback. Use `unftcoin-cli help` to list the server commands. If replacing an existing node, make a verified backup before reusing its data directory.
