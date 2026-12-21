# Contributing to UNFTChain Validator V2

We welcome bug reports, documentation improvements, code review, and patches for the public UNFTChain Validator. This repository covers block and transaction validation, NFT V2 state, peer-to-peer relay, and the Validator's RPC and SQLite wallet support. The mining software is maintained separately.

## Report a problem

Open a [GitHub issue](https://github.com/unftchain/unftchain-core/issues) with the Validator version or commit, operating system, network, and steps to reproduce the problem. Include what you expected and what happened. If the problem concerns a block, include its height and hash when available. Remove credentials, wallet data, and private information from logs before sharing them.

For a suspected vulnerability, see [SECURITY.md](SECURITY.md) before posting details.

## Submit a change

1. Fork the repository, create a topic branch, and open a pull request against `main`.
2. Keep the change focused. Explain why it is needed, how you tested it, and any effect on operators or existing configurations.
3. For changes to consensus, activation heights, or peer-to-peer behavior, describe the compatibility impact on existing validators and miners. Use regtest or Testnet4 for experiments and include the relevant results in the pull request.

## Build and test

Follow [INSTALL.md](INSTALL.md) to build on Debian 12 amd64. Enable the public Validator suite with `-DBUILD_VALIDATOR_TESTS=ON`, then build and check it:

```sh
cmake --build build --parallel 2 --target unftcoind unftcoin-cli validator_nft_tests
ctest --test-dir build --output-on-failure
bash contrib/validator/smoke.sh build/bin
```

[Validator CI](.github/workflows/ci.yml) runs these checks on Debian 12 amd64. The additional integration scripts need a separate regtest fixture and test miner. Ordinary contributions can be checked with the public suite and smoke test.

The project license and copyright notices are in [COPYING](COPYING).
