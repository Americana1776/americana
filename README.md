# Americana (AMRC)

Americana is a fork of [Bitcoin Core](https://github.com/bitcoin/bitcoin). It keeps Bitcoin's rules (10-minute blocks, a starting reward of 50 that halves every 210,000 blocks) with two main changes:

- **Scrypt proof of work** (N=1024, r=1, p=1, as in Litecoin) in place of SHA-256d. Block IDs are still SHA-256d.
- **A permanent tail reward**: once halvings would take the block reward below 1 AMRC, it stays at **1 AMRC per block forever** (about 52,560 AMRC a year).

It also has its own genesis blocks, network magic, ports (P2P 7933, RPC 7932 on mainnet) and address prefixes (`A…`, `a…`, `amr1…`). The programs are named `americanad`, `americana-cli`, `americana-wallet` and so on, and the default data folder is `~/.americana` (`~/Library/Application Support/Americana` on macOS).

This repository is Bitcoin Core's history up to commit `19128e8b`, with Americana's changes as the commits on top.

## Build

Americana builds the same way as Bitcoin Core. See [doc/build-unix.md](doc/build-unix.md), [doc/build-osx.md](doc/build-osx.md) or [doc/build-windows.md](doc/build-windows.md) for the dependencies (CMake, a C++ compiler, Boost, libevent).

```bash
cmake -B build -DBUILD_TESTS=OFF
cmake --build build -j$(nproc)      # on macOS: -j$(sysctl -n hw.ncpu)
```

The programs end up in `build/bin`. To try it on a private test chain (regtest halves every 150 blocks, so the tail reward shows up quickly):

```bash
build/bin/americanad -regtest -daemon
build/bin/americana-cli -regtest createwallet w
ADDR=$(build/bin/americana-cli -regtest getnewaddress)
build/bin/americana-cli -regtest generatetoaddress 1000 $ADDR
build/bin/americana-cli -regtest getblockstats 1000 '["subsidy"]'   # 100000000 = 1 AMRC
```

Bitcoin Core's own unit and functional tests still expect Bitcoin's hashes, rewards and program names, so many of them fail on Americana for now.

## License and credit

Americana is built on Bitcoin Core, by the Bitcoin Core developers, and is released under the MIT license. See [COPYING](COPYING). Bitcoin Core's full commit history is kept in this repository, and its original README is in [doc/README-bitcoin-core.md](doc/README-bitcoin-core.md).
