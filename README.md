# UNFTChain Validator V2

Validator V2 downloads, verifies, and relays UNFTChain blocks and transactions. It validates Proof of Fairness, on-chain attestations, and NFT V2 state. The software does not produce blocks or expose mining RPCs.

NFT V2 consensus rules apply on mainnet from block **20423**. Validator V2 also supports Testnet4 and regtest. The Debian 12 amd64 build includes optional SQLite wallet support. The validator can run with the wallet disabled.

## Install or build

See [INSTALL.md](INSTALL.md) for Debian 12 build and test commands, runtime dependencies, and network ports. Use `unftcoin-cli help` against a running node to inspect its RPC commands.

Keep JSON-RPC on a trusted local interface and authenticate requests. Publish the P2P port if the node should accept inbound peers. Some wallet RPCs and administrative commands are available only in the relevant operating profile.

## Tests

`BUILD_VALIDATOR_TESTS=ON` enables the public Validator test executable. The integration scripts in `test/validator/` require a separate regtest fixture and test miner. Neither is required to build the validator or run its public CTest suite and smoke test.

## License

The MIT license and copyright notices are in [COPYING](COPYING). See the vendored components for their respective license notices. UNFTChain is an independent project derived from the Bitcoin Core architecture.
