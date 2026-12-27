"""Regression tests on real mainnet blocks cached in data/.

Expected numbers come from mempool.space (/api/v1/block/<hash>, fetched
22 Dec 2026): tx count, size, weight, merkle root and totalFees. Our parser
and prevout data must reproduce them exactly.

Known CoinJoins:
  ed3131b5... (block 774518) Whirlpool, 5 in / 5 out of 0.01 BTC. Cited as a
    Whirlpool tx by Kruw on bitcointalk, topic 5482818 (24 Jan 2024).
  0cb4870c... (block 891378) 11 equal outputs of 6,357,366 sats plus 10 other
    outputs: the JoinMarket shape. Found through a web search that attributed
    it to a JoinMarket analyzer write-up; that source page was not confirmed,
    so the label rests on the tx structure.
"""

import json
import os

import pytest

from sherlock import fetch, silentpay
from sherlock.analyze import analyze_items, load_source
from sherlock.model import Context, TxView
from sherlock.heuristics import ALL
from sherlock.parse import parse_block, parse_tx_hex

EXPECTED = {
    170: dict(hash="00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee", txs=2, size=490,
              weight=1960, merkle="7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff", fees=0),
    774518: dict(hash="00000000000000000001690e60716ded387f01f26707c1dcb56c0d5411b31362", txs=2383, size=1390649,
                 weight=3993044, merkle="8ce9c097018450f1a452cd003f54f998549d56559d46abca3013968c1fd10705",
                 fees=23120014),
    891378: dict(hash="00000000000000000000226d1225c589bec2e6ca1cf052dab8edc21c3ef7e7ac", txs=3986, size=1615950,
                 weight=3993672, merkle="c16f845ee6c5e48dd0c6eb845d3e775204f830c4a66588c9ab032e2a677b46c4",
                 fees=12846021),
    981000: dict(hash="00000000000000000000da6603cdb93f3df64a6f64b6ad46f33cbe93bc743d10", txs=6839, size=1453697,
                 weight=3993935, merkle="70ddf56311ceb8449cd571b454333ba21f053ad0b594871dfce82162bad2cf80",
                 fees=955706),
}
KNOWN_COINJOINS = {
    774518: ("ed3131b544fbf00a71709942e483b55e629312ecb181e6e819409f419ee0d226", "whirlpool"),
    891378: ("0cb4870cf2dfa3877851088c673d163ae3c20ebcd6505c0be964d8fbcc856bbf", "joinmarket"),
}


def _need(h):
    if not os.path.exists(fetch.block_path(h)) or fetch.load_prevouts(h) is None:
        pytest.skip(f"block {h} not cached")


_CACHE = {}


def report_for(h):
    if h not in _CACHE:
        _CACHE[h] = analyze_items(load_source(str(h)), sp_tweaks=True)
    return _CACHE[h]


@pytest.mark.parametrize("h", sorted(EXPECTED))
def test_block_matches_mempool_space(h):
    _need(h)
    e = EXPECTED[h]
    b = parse_block(fetch.load_block_bytes(h))
    assert b.header.hash == e["hash"]
    assert len(b.txs) == e["txs"] and b.size == e["size"] and b.weight == e["weight"]
    assert b.header.merkle_root == e["merkle"] == b.computed_merkle_root()
    assert b.header.pow_ok()
    if h >= 227_931:
        assert b.bip34_height() == h
        assert b.witness_commitment_ok() is True
    assert len({t.txid for t in b.txs}) == len(b.txs)


@pytest.mark.parametrize("h", sorted(EXPECTED))
def test_fees_and_summary(h):
    _need(h)
    s = report_for(h)["blocks"][0]["summary"]
    assert s["fees_known"] and s["total_fees"] == EXPECTED[h]["fees"]
    assert s["coinbase_matches_fees"] is True
    assert s["merkle_root_ok"] and s["height"] == h
    assert sum(s["output_script_types"].values()) == s["output_count"]
    fr = s["fee_rate"]
    if fr["count"]:
        assert fr["min"] <= fr["p10"] <= fr["p50"] <= fr["p90"] <= fr["max"]


@pytest.mark.parametrize("h", sorted(KNOWN_COINJOINS))
def test_known_coinjoin_flagged(h):
    _need(h)
    txid, pattern = KNOWN_COINJOINS[h]
    rep = report_for(h)
    t = next(x for x in rep["blocks"][0]["transactions"] if x["txid"] == txid)
    cj = [f for f in t["findings"] if f["label"] == "coinjoin"]
    assert cj and cj[0]["details"]["pattern"] == pattern and cj[0]["confidence"] >= 0.75
    assert "coinjoin" in t["tags"]
    assert not any(f["label"] == "common_input_ownership" for f in t["findings"])
    assert not any(txid in c["txids"] for c in rep["clusters"])


@pytest.mark.parametrize("txid,pattern", list(KNOWN_COINJOINS.values()))
def test_known_coinjoin_standalone_fixture(txid, pattern):
    with open(os.path.join(fetch.DATA, "txs", f"{txid}.json")) as f:
        d = json.load(f)
    tx = parse_tx_hex(d["hex"])
    v = TxView(tx, [(p[0], bytes.fromhex(p[1])) for p in d["prevouts"]])
    ctx = Context(height=d["block_height"])
    for m in ALL:
        m.run(v, ctx)
    assert any(f.label == "coinjoin" and f.details["pattern"] == pattern for f in v.findings)
    assert v.fee == sum(p[0] for p in d["prevouts"]) - sum(o.value for o in tx.vout) > 0


def test_recent_block_bip352_tweaks():
    _need(981000)
    rep = report_for(981000)
    s = rep["blocks"][0]["summary"]
    tweaks = [t["bip352_tweak"] for t in rep["blocks"][0]["transactions"] if "bip352_tweak" in t]
    assert s["bip352"]["eligible_txs"] == len(tweaks) > 100
    from keyforge.secp256k1 import Point
    for tw in tweaks[:50]:
        assert Point.parse(bytes.fromhex(tw)).on_curve()


def test_scanning_real_block_with_test_keys_finds_nothing():
    """No false positives: BIP352 test keys own nothing on mainnet."""
    _need(774518)
    from keyforge.secp256k1 import g_mul
    b_scan = int("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c", 16)
    B_spend = g_mul(int("9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3", 16))
    items = load_source("774518")
    from sherlock.analyze import PrevoutResolver
    res = PrevoutResolver()
    res.add_cache(items[0][2])
    block = parse_block(items[0][0])
    found = []
    for tx in block.txs:
        found += silentpay.scan_tx(TxView(tx, res.for_tx(tx)), b_scan, B_spend, [0, 1])
    assert found == []


def test_all_blocks_together():
    for h in EXPECTED:
        _need(h)
    items = []
    for h in sorted(EXPECTED):
        items += load_source(str(h))
    rep = analyze_items(items)
    t = rep["totals"]
    assert t["blocks"] == 4 and t["transactions"] == sum(e["txs"] for e in EXPECTED.values())
    assert t["clusters"] > 0 and t["largest_cluster"] >= 2
    assert t["total_ms"] < 60_000
