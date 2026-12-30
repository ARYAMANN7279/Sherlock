# Sherlock

A Bitcoin chain analysis engine in pure Python (standard library only). It parses real mainnet blocks, computes every fee from the spent outputs, runs nine privacy heuristics with a confidence and an explanation per finding, clusters addresses with union-find, and shows the result as JSON, Markdown and a local web report. It also implements BIP352 silent payments (send, scan, labels, addresses) and passes all of the official test vectors.

Educational code: not constant time, test keys only, never real funds.

## Run

Tested on Python 3.14. Nothing to install (pytest only for the tests).

```
python3 -m pytest -q                            # all tests
python3 cli.py analyze 774518 --json out.json --md report.md
python3 cli.py analyze 170 774518 891378 981000 --sp-tweaks --json out/all.json
python3 cli.py analyze path/to/blk00000.dat --max-blocks 10   # xor.dat next to it is used
python3 cli.py analyze block.hex                # raw block as hex, or .bin / .bin.gz
python3 cli.py serve                            # http://127.0.0.1:8352 (PORT env also works)
python3 cli.py serve --report out/all.json
python3 cli.py sp-address --scan-key <hex> --spend-key <hex> --label 1
python3 cli.py sp-send --input <txid>:<vout>:<privkey>[:taproot] --recipient sp1q...
python3 cli.py sp-scan --scan-key <hex> --spend-key <hex> --block 981000
python3 cli.py fetch 800000                     # cache another block from mempool.space
```

Errors come back as JSON (`{"error": {"code", "message"}}`, exit code 1). A cached height (e.g. `774518`) reads `data/`; other inputs are files.

## Features

| Module | Job |
|---|---|
| `parse.py` | blocks, headers, varints, legacy + segwit txs, txid/wtxid, weight, merkle root, witness commitment, BIP34 height, subsidy |
| `blkfile.py` | Bitcoin Core `blk*.dat` records (magic + size), XOR key from `xor.dat` (Core 28+) |
| `script.py` | output and input types (incl. p2sh-p2wpkh, taproot key vs script path, P2A), pushes, addresses |
| `fetch.py` | read-only mempool.space client with a resumable cache in `data/` |
| `model.py` | `TxView` (tx + prevouts + fee), `Finding`, shared `Context` |
| `heuristics/` | one module per heuristic, listed below |
| `analyze.py` | the pipeline, block summaries, the JSON report |
| `cluster.py` | union-find clusters and a small graph per cluster |
| `silentpay.py` | BIP352 |
| `report_md.py` | Markdown report |
| `web/` | `http.server` JSON API and a static HTML/JS page (no CDN) |
| `craft.py` | builds synthetic txs for tests and demos |

Heuristics (each file explains its rule, confidence and limits):

| id | Finds | Confidence |
|---|---|---|
| `coinjoin` | Whirlpool, Wasabi 1/2, JoinMarket and generic equal output joins | 0.35 to 0.95 |
| `cioh` | common input ownership (skipped for CoinJoins) | 0.9 |
| `consolidation` | many-in one-out consolidations, one-to-many batch payments | 0.7 to 0.9 |
| `self_transfer` | outputs back to input addresses; fresh same type sweeps | 0.95 / 0.4 |
| `change` | change output by vote: script reuse, type match, round amount, unnecessary input, reused address, largest output | 0.3 to 0.95 |
| `address_reuse` | reuse inside a tx and across the analyzed blocks | 1.0 (fact) |
| `peeling` | peel steps and chains that continue through the large output | 0.3 to 0.85 |
| `opreturn` | OP_RETURN kinds (runestone, omni, text, data), ordinals envelopes, BRC-20 | 1.0 (fact) |
| `feerate` | RBF signal, anti fee sniping locktime, per block fee outliers | 0.8 to 1.0 |

## Design

- Heuristics only see a `TxView`, so a real block, a blk file and a crafted test tx go through the same code.
- Order matters and is fixed: `coinjoin` runs first and tags txs that `cioh`, `change` and the clusters must skip.
- OP_RETURN and pay-to-anchor (P2A) outputs have no owner. All P2A outputs share one address (`bc1pfeessrawgf`); counting it as an owner produced thousands of fake self transfers in block 981000 before this rule.
- Prevouts come from the cache or from outputs created earlier in the run, so a blk file is analyzable offline for spends inside the file.

## Results (measured 23 Dec 2026, Apple M2, Python 3.14.2)

Data: 4 real mainnet blocks, 4.3 MB cached in `data/` (see `data/SOURCES.md`).

| Block | Date | Txs | Total fees (sats) | Median fee rate per tx / per vbyte | CoinJoins (conf >= 0.5) | BIP352 eligible txs |
|---|---|---|---|---|---|---|
| 170 | 2009-01-12 | 2 | 0 | 0 / 0 | 0 | 0 |
| 774518 | 2023-02-01 | 2,383 | 23,120,014 | 17.50 / 16.00 | 4 Whirlpool | 18 |
| 891378 | 2025-04-07 | 3,986 | 12,846,021 | 5.29 / 5.14 | 2 JoinMarket, 2 Wasabi 2 | 281 |
| 981000 | 2026-12-21 | 6,839 | 955,706 | 0.013 / 0.20 | 1 JoinMarket, 2 Wasabi 2 | 141 |

- All four blocks: tx count, size, weight and merkle root equal mempool.space's values, the witness commitment and PoW check out, and the total fees equal mempool.space's `totalFees` exactly. Coinbase output = subsidy + fees in every block. Fees are known for all 13,206 non-coinbase txs.
- 13,210 txs, 24,232 inputs, 35,976 outputs, 32,427 findings. 987 clusters with 2+ addresses covering 7,911 addresses; the largest has 819 addresses.
- Speed: 2.5 s for all four blocks without BIP352 (about 5,300 txs/s), 4.0 s with BIP352 tweaks for the 440 eligible txs. Parsing is about 50 ms per full block; most time is heuristics and, for tweaks, elliptic curve math in pure Python.
- The known Whirlpool tx (`ed3131b5...`) and the JoinMarket shaped tx (`0cb4870c...`) are flagged; neither is used for clustering.
- Block 981000 surprise: 4,554 of its 6,839 txs are a Runes mint chain. Each tx spends the previous one's P2A anchor, makes a new anchor plus a runestone and pays 1 sat (0.013 sat/vB); 4,347 of them spend a parent in the same block. That is why the per tx median is 0.013 sat/vB while the per vbyte median is 0.20.
- BIP352: all 31 cases of the official vectors pass (31 send checks, 32 receive checks including labels, change label, K_max, annex, malleated p2pkh, NUMS and zero sum keys), with matching shared secrets, tweaks and BIP340 signatures. Scanning block 981000 with the BIP test keys checks 141 eligible txs in 2.6 s and finds nothing, as it should.

Full output: `results/report.md` and `results/summary.json`. The full JSON report (`out/all.json`, 19 MB) is not kept in git; regenerate it with the command above.

## Tests

`python3 -m pytest -q`: 447 tests pass in a few seconds (138 for sherlock, 309 for the vendored keyforge). They cover the BIP352 vectors, every heuristic on crafted transactions, the parser, the CLI and web server, and regression checks on the 4 real blocks.

## Built on keyforge

Hashes, secp256k1, bech32 and addresses come from keyforge, my from-scratch secp256k1 / BIP32 / address library. It is vendored in `keyforge/` with its own tests, so this repo runs on its own.

## Honest limits

- Every heuristic is a guess. CoinJoin, PayJoin and careful wallets (random change type, non-round amounts, no address reuse) break them on purpose. PayJoin looks like a normal payment and cannot be filtered.
- CoinJoin shapes can be faked by one person; a batch of equal payouts can look like a join. Confidence is lower for the generic pattern, and postage size equal outputs (below 5,000 sats) are ignored.
- Only the analyzed blocks are known. Address reuse and peeling chains that cross the edge of the data are missed, so those counts are lower bounds.
- Change detection picks at most one output and only with a clear margin; it says nothing for most batch payments.
- Clusters use common input links only (change linking is opt-in), so they are smaller and safer than a commercial tool's, not complete.
- blk files: `rev*.dat` undo data is not parsed, so fees in a blk file are only known for spends of outputs created earlier in the same run.
- BIP352: tweaks are computed and scanned with keys held locally; there is no public dataset of real silent payment outputs to check against, so the real chain part is tested for consistency and no false positives only.
- Pure Python: fine for a few blocks, slow for the whole chain.

## Sources

- BIP352 test vectors: `vectors/bip352-send-and-receive.json`, from bitcoin/bips `bip-0352/send_and_receive_test_vectors.json` at commit f2e3928d6b67712c05f50b615e020e9f67cce71f (blob 1e0690ca).
- Block data: mempool.space REST API, read-only, cached (`data/SOURCES.md`).
- Whirlpool example tx: bitcointalk topic 5482818 (Kruw, 24 Jan 2024).

## License

MIT, see `LICENSE`.
