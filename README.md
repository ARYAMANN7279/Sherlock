# Sherlock

A Bitcoin chain analysis engine in pure Python (standard library only).

## Status

- Block and transaction parser (segwit, txid/wtxid, weight, merkle root, witness commitment, BIP34 height).
- Script and address types, including taproot key vs script path and pay-to-anchor.
- Nine heuristics, each with a confidence and an explanation: coinjoin, cioh, consolidation, self_transfer, change, address_reuse, peeling, opreturn, feerate.
- Union-find address clustering.
- BIP352 silent payments: send, scan, labels. All official test vectors pass.
- Four real mainnet blocks cached in `data/`; tx count, size, weight, merkle root and total fees match mempool.space exactly.

Next: a Markdown report, a local web report and a command line.

```bash
python3 -m pytest -q
```

Built on `keyforge/`, my from-scratch secp256k1 / BIP32 / address library, vendored here.

MIT license.
