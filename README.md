# sherlock

A Bitcoin chain analysis engine in pure Python (standard library only). Work in progress.

Plan: parse real mainnet blocks, compute every fee, run privacy heuristics (CoinJoin, common input ownership, change detection and more) with a confidence for each finding, cluster addresses, and implement BIP352 silent payments.

First piece: a reader for Bitcoin Core's `blk*.dat` files, including the `xor.dat` key.

MIT license.
