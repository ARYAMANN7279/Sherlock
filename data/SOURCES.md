# Data sources

All files here were downloaded read-only from the public mempool.space REST API
on 22-23 Dec 2026 with `python3 -m sherlock.fetch` (or `cli.py fetch`). Nothing
here is private. The fetcher waits between requests and caches everything, so
the API is hit once.

| File | API source | What |
|---|---|---|
| `blocks/<height>.bin.gz` | `/api/block-height/<h>`, `/api/block/<hash>/raw` | raw block bytes, gzip |
| `prevouts/<height>.json.gz` | `/api/block/<hash>/txs/<start>` (25 txs a page) | value and scriptPubKey of every input's prevout |
| `txs/<txid>.json` | `/api/tx/<txid>`, `/api/tx/<txid>/hex` | one tx plus its prevouts |

Blocks:

| Height | Why | Txs | Size |
|---|---|---|---|
| 170 | first bitcoin payment (Satoshi to Hal Finney), legacy p2pk | 2 | 490 B |
| 774518 | Feb 2023, contains the Whirlpool tx ed3131b5... | 2,383 | 1.39 MB |
| 891378 | Apr 2025, contains the JoinMarket-shaped tx 0cb4870c... | 3,986 | 1.62 MB |
| 981000 | Dec 2026, a recent full block (sub-1 sat/vB fees era) | 6,839 | 1.45 MB |

Known CoinJoin txs:

- `ed3131b544fbf00a71709942e483b55e629312ecb181e6e819409f419ee0d226`: Whirlpool,
  5 inputs and 5 outputs of 0.01 BTC. Posted as an example Whirlpool tx by Kruw,
  bitcointalk topic 5482818 (24 Jan 2024): https://bitcointalk.org/index.php?topic=5482818.0
- `0cb4870cf2dfa3877851088c673d163ae3c20ebcd6505c0be964d8fbcc856bbf`: 12 inputs,
  11 equal outputs of 6,357,366 sats and 10 other outputs, the JoinMarket shape.
  A web search attributed it to a JoinMarket analyzer write-up, but that page
  could not be opened, so the label is based on the structure only (unverified source).

Expected values used by the tests (tx count, size, weight, merkle root, total
fees) come from `/api/v1/block/<hash>` on the same days.
