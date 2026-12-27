"""Analysis engine: blocks in, JSON report out.

Pipeline for each block:
  1. parse the raw block, check merkle root, witness commitment and PoW
  2. build a TxView per tx, resolving prevouts from the cache (data/prevouts)
     or from outputs created earlier in the analyzed data
  3. run every heuristic in order on every tx, then each module's block pass
  4. summarize: script-type mix, fee-rate percentiles, heuristic hit counts
After all blocks: union-find clusters over common-input links.
"""

import gzip
import os
import time
from collections import Counter
from typing import Dict, List, Optional, Tuple

from . import blkfile, fetch, silentpay
from .cluster import build_clusters, cluster_graph
from .heuristics import ALL as HEURISTICS
from .heuristics.feerate import percentile
from .model import Context, TxView
from .parse import Block, block_subsidy, parse_block

VERSION = "1.0.0"
IO_CAP = 100  # inputs/outputs listed per tx in the JSON (counts are always exact)


class PrevoutResolver:
    """Finds (value, scriptPubKey) for an input."""

    def __init__(self):
        self.cached: Dict[str, list] = {}       # txid -> [[value, spk_hex] | None, ...]
        self.created: Dict[Tuple[str, int], Tuple[int, bytes]] = {}

    def add_cache(self, prevouts: Optional[dict]):
        if prevouts:
            self.cached.update(prevouts)

    def for_tx(self, tx) -> List[Optional[Tuple[int, bytes]]]:
        if tx.is_coinbase:
            return [None]
        c = self.cached.get(tx.txid)
        if c is not None and len(c) == len(tx.vin):
            return [None if p is None else (p[0], bytes.fromhex(p[1])) for p in c]
        return [self.created.get((i.prev_txid_hex, i.prev_vout)) for i in tx.vin]

    def record_outputs(self, tx):
        for n, o in enumerate(tx.vout):
            self.created[(tx.txid, n)] = (o.value, o.script_pubkey)


# ---------------- loading inputs ----------------

def load_source(src: str):
    """Return a list of (raw_block, height_hint, prevouts_or_None, label).

    src can be: a cached height ("774518" or "height:774518"), a .hex file,
    a raw .bin/.bin.gz block, or a Bitcoin Core blk*.dat file (xor.dat next to
    it is used automatically).
    """
    s = src[7:] if src.startswith("height:") else src
    if s.isdigit() and not os.path.exists(s):
        h = int(s)
        if not os.path.exists(fetch.block_path(h)):
            raise FileNotFoundError(f"block {h} is not cached; run: python3 -m sherlock.fetch {h}")
        return [(fetch.load_block_bytes(h), h, fetch.load_prevouts(h), f"height {h}")]
    if not os.path.exists(src):
        raise FileNotFoundError(src)
    name = os.path.basename(src)
    if name.startswith("blk") and name.endswith(".dat"):
        out = []
        for net, off, raw in blkfile.read_blk_file(src):
            out.append((raw, None, None, f"{name}@{off} ({net})"))
        return out
    opener = gzip.open if src.endswith(".gz") else open
    with opener(src, "rb") as f:
        data = f.read()
    stripped = data.strip()
    if stripped and all(c in b"0123456789abcdefABCDEF" for c in stripped[:200]):
        data = bytes.fromhex(stripped.decode())
    return [(data, None, None, name)]


# ---------------- summary ----------------

def summarize(block: Block, height: Optional[int], views: List[TxView], timing: dict) -> dict:
    txs = len(views)
    out_types, out_values, in_types = Counter(), Counter(), Counter()
    for v in views:
        for t, val in zip(v.out_types, v.out_values):
            out_types[t] += 1
            out_values[t] += val
        if not v.is_coinbase:
            in_types.update(v.in_types)
    rates = sorted(v.feerate for v in views if v.feerate is not None)
    # vsize-weighted median: the fee rate paid by the middle vbyte of the block
    wm = None
    pairs = sorted((v.feerate, v.tx.vsize) for v in views if v.feerate is not None)
    if pairs:
        half, acc = sum(s for _, s in pairs) / 2, 0
        for r, s in pairs:
            acc += s
            if acc >= half:
                wm = r
                break
    fees_known = all(v.fee is not None for v in views if not v.is_coinbase)
    total_fee = sum(v.fee for v in views if v.fee is not None)
    cb_value = sum(views[0].out_values)
    subsidy = block_subsidy(height) if height is not None else None
    hits, labels = Counter(), Counter()
    for v in views:
        mods = set()
        for f in v.findings:
            labels[f.label] += 1
            mods.add(f.heuristic)
        hits.update(mods)
    patterns = Counter(f.details.get("pattern") for v in views for f in v.findings if f.label == "coinjoin")
    op_protocols = Counter(f.details["protocol"] for v in views for f in v.findings if f.label == "op_return")
    non_cb = [v for v in views if not v.is_coinbase]
    return {
        "hash": block.header.hash,
        "height": height,
        "time": block.header.time,
        "prev_hash": block.header.prev_hash,
        "merkle_root": block.header.merkle_root,
        "merkle_root_ok": block.computed_merkle_root() == block.header.merkle_root,
        "witness_commitment_ok": block.witness_commitment_ok(),
        "pow_ok": block.header.pow_ok(),
        "bits": f"{block.header.bits:08x}",
        "size": block.size,
        "weight": block.weight,
        "tx_count": txs,
        "input_count": sum(len(v.tx.vin) for v in non_cb),
        "output_count": sum(len(v.tx.vout) for v in views),
        "segwit_txs": sum(1 for v in non_cb if v.tx.segwit),
        "rbf_txs": sum(1 for v in non_cb if "rbf" in v.tags),
        "fees_known": fees_known,
        "total_fees": total_fee if fees_known else None,
        "coinbase_value": cb_value,
        "subsidy": subsidy,
        "coinbase_matches_fees": (cb_value == subsidy + total_fee) if (fees_known and subsidy is not None) else None,
        "fee_rate": {
            "count": len(rates),
            "min": rates[0] if rates else None,
            "p10": percentile(rates, 10), "p25": percentile(rates, 25), "p50": percentile(rates, 50),
            "p75": percentile(rates, 75), "p90": percentile(rates, 90), "p99": percentile(rates, 99),
            "max": rates[-1] if rates else None,
            "mean": (sum(rates) / len(rates)) if rates else None,
            "vsize_weighted_median": wm,
        },
        "output_script_types": dict(out_types.most_common()),
        "output_value_by_type": dict(out_values.most_common()),
        "input_script_types": dict(in_types.most_common()),
        "heuristic_tx_hits": dict(hits.most_common()),
        "finding_labels": dict(labels.most_common()),
        "coinjoin_patterns": dict(patterns.most_common()),
        "op_return_protocols": dict(op_protocols.most_common()),
        "timing_ms": timing,
    }


def _round_floats(d):
    if isinstance(d, float):
        return round(d, 3)
    if isinstance(d, dict):
        return {k: _round_floats(v) for k, v in d.items()}
    if isinstance(d, list):
        return [_round_floats(v) for v in d]
    return d


def tx_json(v: TxView, sp_tweak: Optional[str] = None) -> dict:
    tx = v.tx
    ins = []
    for i, txin in enumerate(tx.vin[:IO_CAP]):
        ins.append({"prev": None if v.is_coinbase else f"{txin.prev_txid_hex}:{txin.prev_vout}",
                    "type": v.in_types[i], "address": v.in_ids[i], "value": v.in_values[i],
                    "sequence": txin.sequence})
    outs = [{"n": n, "value": v.out_values[n], "type": v.out_types[n], "address": v.out_ids[n]}
            for n in range(min(len(tx.vout), IO_CAP))]
    d = {
        "txid": tx.txid, "wtxid": tx.wtxid, "index": v.index, "version": tx.version,
        "locktime": tx.locktime, "size": tx.total_size, "vsize": tx.vsize, "weight": tx.weight,
        "segwit": tx.segwit, "coinbase": v.is_coinbase, "fee": v.fee,
        "feerate": round(v.feerate, 3) if v.feerate is not None else None,
        "rbf": tx.signals_rbf() if not v.is_coinbase else False,
        "input_count": len(tx.vin), "output_count": len(tx.vout),
        "inputs": ins, "outputs": outs,
        "findings": [f.to_json() for f in v.findings],
        "tags": sorted(t for t in v.tags if ":" not in t or t.startswith(("change", "op_return"))),
    }
    if sp_tweak:
        d["bip352_tweak"] = sp_tweak
    return d


# ---------------- main entry ----------------

def analyze_sources(sources: List[str], sp_tweaks: bool = False, link_change: bool = False,
                    max_blocks: Optional[int] = None, log=None) -> dict:
    items = []
    for s in sources:
        items += load_source(s)
    if max_blocks:
        items = items[:max_blocks]
    return analyze_items(items, sp_tweaks=sp_tweaks, link_change=link_change, log=log)


def analyze_items(items, sp_tweaks: bool = False, link_change: bool = False, log=None) -> dict:
    t_start = time.perf_counter()
    resolver = PrevoutResolver()
    ctx = Context()
    blocks_out = []
    all_views: List[TxView] = []
    for raw, height, prevouts, label in items:
        t0 = time.perf_counter()
        block = parse_block(raw)
        t1 = time.perf_counter()
        if height is None:
            bh = block.bip34_height()
            height = bh if bh is not None and block.header.version >= 2 else None
        resolver.add_cache(prevouts)
        ctx.height = height
        views = []
        for idx, tx in enumerate(block.txs):
            v = TxView(tx, resolver.for_tx(tx), index=idx)
            resolver.record_outputs(tx)
            for h in HEURISTICS:
                h.run(v, ctx)
            views.append(v)
        for h in HEURISTICS:
            fin = getattr(h, "finalize", None)
            if fin:
                fin(views, ctx)
        t2 = time.perf_counter()
        tweaks, eligible = {}, 0
        if sp_tweaks:
            for v in views:
                d = silentpay.tx_tweak_data(v)
                if d:
                    tweaks[v.txid] = d["tweak"]
            eligible = len(tweaks)
        t3 = time.perf_counter()
        timing = {"parse": round((t1 - t0) * 1000, 1), "heuristics": round((t2 - t1) * 1000, 1)}
        summary = summarize(block, height, views, timing)
        summary["source"] = label
        if sp_tweaks:
            timing["bip352_tweaks"] = round((t3 - t2) * 1000, 1)
            summary["bip352"] = {"eligible_txs": eligible}
        blocks_out.append({"summary": _round_floats(summary),
                           "transactions": [tx_json(v, tweaks.get(v.txid)) for v in views]})
        all_views += views
        if log:
            log(f"{label}: {len(views)} txs, parse {timing['parse']} ms, heuristics {timing['heuristics']} ms")
    t_c = time.perf_counter()
    clusters = build_clusters(all_views, link_change=link_change)
    by_txid = {v.txid: v for v in all_views}
    top = []
    for c in clusters[:200]:
        entry = {"id": c["id"], "size": c["size"], "addresses": c["addresses"][:200],
                 "txids": c["txids"][:100], "tx_count": len(c["txids"])}
        if c["id"] < 50:
            entry["graph"] = cluster_graph(c, by_txid)
        top.append(entry)
    t_end = time.perf_counter()
    totals = {
        "blocks": len(blocks_out),
        "transactions": len(all_views),
        "inputs": sum(b["summary"]["input_count"] for b in blocks_out),
        "outputs": sum(b["summary"]["output_count"] for b in blocks_out),
        "findings": sum(len(v.findings) for v in all_views),
        "clusters": len(clusters),
        "clustered_addresses": sum(c["size"] for c in clusters),
        "largest_cluster": clusters[0]["size"] if clusters else 0,
        "cluster_ms": round((t_end - t_c) * 1000, 1),
        "total_ms": round((t_end - t_start) * 1000, 1),
        "heuristics": [{"id": h.ID, "name": h.NAME} for h in HEURISTICS],
    }
    return {"tool": "sherlock", "version": VERSION, "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "totals": totals, "blocks": blocks_out, "clusters": top}
