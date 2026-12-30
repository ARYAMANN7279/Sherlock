# Sherlock chain-analysis report

Generated 2026-12-23 05:46:43 by sherlock 1.0.0.

- Blocks: 4, transactions: 13,210, inputs: 24,232, outputs: 35,976
- Findings: 32,427
- Clusters (common-input, size >= 2): 987 covering 7,911 addresses, largest 819
- Total time: 4001 ms

## Block 170 (height 170)

- Hash `00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee`
- Merkle root ok: True, witness commitment ok: None, PoW ok: True
- 2 txs, 490 bytes, weight 1,960
- Fees: 0 sats; coinbase 5,000,000,000 sats; subsidy 5,000,000,000 sats; coinbase = subsidy + fees: True
- Fee rate sat/vB: p10 0.00, median 0.00, p90 0.00, max 0.00 (vsize-weighted median 0.00)

| Output type | Count |
|---|---|
| p2pk | 3 |

| Heuristic | Txs flagged |
|---|---|
| address_reuse | 1 |
| change | 1 |

| Finding | Count |
|---|---|
| change_output | 1 |
| reuse_in_tx | 1 |

## Block 774518 (height 774518)

- Hash `00000000000000000001690e60716ded387f01f26707c1dcb56c0d5411b31362`
- Merkle root ok: True, witness commitment ok: True, PoW ok: True
- 2,383 txs, 1,390,649 bytes, weight 3,993,044
- Fees: 23,120,014 sats; coinbase 648,120,014 sats; subsidy 625,000,000 sats; coinbase = subsidy + fees: True
- Fee rate sat/vB: p10 13.18, median 17.50, p90 33.86, max 560.49 (vsize-weighted median 16.00)

| Output type | Count |
|---|---|
| p2wpkh | 3,228 |
| p2sh | 2,652 |
| p2pkh | 1,628 |
| p2wsh | 650 |
| p2tr | 35 |
| op_return | 22 |

| Heuristic | Txs flagged |
|---|---|
| change | 1,419 |
| peeling | 847 |
| feerate | 824 |
| address_reuse | 684 |
| cioh | 433 |
| consolidation | 225 |
| self_transfer | 223 |
| opreturn | 22 |
| coinjoin | 7 |

| Finding | Count |
|---|---|
| change_output | 1,419 |
| peel_step | 791 |
| rbf_signaled | 616 |
| reuse_in_tx | 568 |
| common_input_ownership | 429 |
| anti_fee_sniping | 373 |
| possible_self_transfer | 214 |
| reused_input | 177 |
| reused_output | 131 |
| consolidation | 130 |
| batch_payment | 95 |
| peel_chain | 56 |
| fee_outlier | 30 |
| op_return | 21 |
| self_transfer | 9 |
| coinjoin | 7 |
| cioh_skipped_coinjoin | 4 |
| inscription | 1 |

CoinJoin patterns: whirlpool 4, equal_output 3

CoinJoin txs (first 10):

- `33defd558ee474eed8e3c31fdb46ce6db05fad210316676e84f247526e4f8b5e` (5 in, 5 out)
- `43563f392e32ac375f716c9ff7473fddc0b3a082c6e25280a6f748a23f4afbca` (5 in, 5 out)
- `7db5ad8f491e00a00da386f09a48239f61599fea2a10d5ab9f7555676ca0c3fb` (5 in, 5 out)
- `ed3131b544fbf00a71709942e483b55e629312ecb181e6e819409f419ee0d226` (5 in, 5 out)

## Block 891378 (height 891378)

- Hash `00000000000000000000226d1225c589bec2e6ca1cf052dab8edc21c3ef7e7ac`
- Merkle root ok: True, witness commitment ok: True, PoW ok: True
- 3,986 txs, 1,615,950 bytes, weight 3,993,672
- Fees: 12,846,021 sats; coinbase 325,346,021 sats; subsidy 312,500,000 sats; coinbase = subsidy + fees: True
- Fee rate sat/vB: p10 4.22, median 5.29, p90 14.31, max 294.20 (vsize-weighted median 5.13)

| Output type | Count |
|---|---|
| p2wpkh | 8,516 |
| p2pkh | 1,830 |
| p2sh | 1,255 |
| p2tr | 584 |
| p2wsh | 494 |
| op_return | 63 |

| Heuristic | Txs flagged |
|---|---|
| change | 2,040 |
| address_reuse | 1,737 |
| feerate | 1,723 |
| peeling | 1,154 |
| self_transfer | 660 |
| cioh | 503 |
| consolidation | 349 |
| opreturn | 83 |
| coinjoin | 4 |

| Finding | Count |
|---|---|
| change_output | 2,040 |
| reuse_in_tx | 1,455 |
| rbf_signaled | 1,435 |
| peel_step | 879 |
| possible_self_transfer | 630 |
| reused_input | 564 |
| anti_fee_sniping | 524 |
| common_input_ownership | 499 |
| reused_output | 333 |
| peel_chain | 275 |
| batch_payment | 234 |
| fee_outlier | 233 |
| consolidation | 115 |
| op_return | 62 |
| self_transfer | 30 |
| brc20 | 19 |
| coinjoin | 4 |
| cioh_skipped_coinjoin | 4 |
| inscription | 3 |

CoinJoin patterns: joinmarket 2, wasabi2 2

CoinJoin txs (first 10):

- `0cb4870cf2dfa3877851088c673d163ae3c20ebcd6505c0be964d8fbcc856bbf` (12 in, 21 out)
- `288b1d931e903008bc7f23804d2931564c1464bf9be9c5df1ce5d9e217163607` (25 in, 45 out)
- `b3485bc12892f7b51133250e8bbb7ec0ee21e138135c6cc130686dad4142cf20` (43 in, 57 out)
- `2d3c81911ef45c7759da3511433d4c6e245db8ccb474a022bb5e41f92777cd4d` (27 in, 18 out)

## Block 981000 (height 981000)

- Hash `00000000000000000000da6603cdb93f3df64a6f64b6ad46f33cbe93bc743d10`
- Merkle root ok: True, witness commitment ok: True, PoW ok: True
- 6,839 txs, 1,453,697 bytes, weight 3,993,935
- Fees: 955,706 sats; coinbase 313,455,706 sats; subsidy 312,500,000 sats; coinbase = subsidy + fees: True
- Fee rate sat/vB: p10 0.01, median 0.01, p90 1.45, max 250.00 (vsize-weighted median 0.20)

| Output type | Count |
|---|---|
| op_return | 5,970 |
| p2a | 4,762 |
| p2wpkh | 3,335 |
| p2tr | 517 |
| p2pkh | 168 |
| p2sh | 163 |
| p2wsh | 101 |

| Heuristic | Txs flagged |
|---|---|
| feerate | 6,292 |
| opreturn | 5,976 |
| address_reuse | 1,805 |
| self_transfer | 1,513 |
| change | 409 |
| peeling | 222 |
| cioh | 146 |
| consolidation | 93 |
| coinjoin | 3 |

| Finding | Count |
|---|---|
| rbf_signaled | 6,286 |
| op_return | 5,969 |
| reuse_in_tx | 1,660 |
| reused_input | 1,450 |
| self_transfer | 1,361 |
| change_output | 409 |
| peel_step | 218 |
| reused_output | 165 |
| possible_self_transfer | 152 |
| common_input_ownership | 143 |
| anti_fee_sniping | 86 |
| consolidation | 56 |
| batch_payment | 37 |
| brc20 | 8 |
| peel_chain | 4 |
| fee_outlier | 3 |
| coinjoin | 3 |
| cioh_skipped_coinjoin | 3 |
| inscription | 3 |

CoinJoin patterns: wasabi2 2, joinmarket 1

CoinJoin txs (first 10):

- `ecbb29152cf5800665d416fb4a5a3a9c4a5760efc86ad9573b07952f7a5bfd19` (59 in, 7 out)
- `d9798db4e8c7021021592fecb91a2eb8fe11c063c8295f3cab7fe302a394ba51` (263 in, 283 out)
- `7518552a2a6a205d723645974e6b4aa7558aa738e18ab44c19c3c78b74b916f2` (38 in, 44 out)

## Largest clusters

| # | Addresses | Linking txs | Example address |
|---|---|---|---|
| 0 | 819 | 7 | `bc1q0074kwthhpcdyp9pf0scf679vgs3xwasyyqaj2` |
| 1 | 510 | 1 | `31kr5mMh8SXvy34ZPFBFoG4DMtpvVtrhQb` |
| 2 | 409 | 5 | `127N5Awv8zkvmHmofb5CLTHS3fQwxhomHZ` |
| 3 | 238 | 1 | `33Aw2btb3rASuwF6M7R54H6LewvaRUFbEs` |
| 4 | 213 | 3 | `123ZRhvQLQAnyNHD54na73TaXSRdfe2pB6` |
| 5 | 141 | 2 | `11jwCKwDcQtUD8hr419Rpx1Ao53FxG9Nf` |
| 6 | 119 | 1 | `1ACu9bnzdUgHRU4D7T8mJ9QHkZyywAMHLE` |
| 7 | 114 | 2 | `bc1q0ypzx6j3rzsw3u55gmtva2f0gza34qd756dcns` |
| 8 | 106 | 1 | `114JNqFYxfK65tV5szenAsdMY7EnVFxi1c` |
| 9 | 106 | 2 | `bc1p0gm3rr85gxf5efz08fl9cq3uj7jrqltgus7367smxfmvsuqamgpsmjgzqe` |

Heuristics are probabilistic. See README.md for their limits.
