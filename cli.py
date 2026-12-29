#!/usr/bin/env python3
"""sherlock command line.

  python3 cli.py analyze <block.hex|block.bin|blkNNNNN.dat|height> ... --json out.json [--md out.md]
  python3 cli.py serve [--port 8352] [--report out.json ...] [sources ...]
  python3 cli.py sp-address --scan-key HEX --spend-key HEX [--label M] [--hrp tsp]
  python3 cli.py sp-send --input TXID:VOUT:PRIVKEY[:taproot] ... --recipient SP_ADDR ...
  python3 cli.py sp-scan --scan-key HEX --spend-pub HEX (--tx FILE.json | --block HEIGHT) [--label M]
  python3 cli.py fetch <height|txid> ...

Errors are printed as JSON: {"error": {"code": ..., "message": ...}} with exit code 1.
Keys: BIP test vectors or throwaway keys only. Never real funds.
"""

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(1, os.path.join(HERE, "keyforge"))  # vendored copy

from sherlock import analyze as A  # noqa: E402
from sherlock import fetch, report_md, silentpay as sp  # noqa: E402
from sherlock.model import TxView  # noqa: E402
from sherlock.parse import parse_block, parse_tx_hex  # noqa: E402


def _err(code, msg):
    print(json.dumps({"error": {"code": code, "message": str(msg)}}))
    return 1


def cmd_analyze(a):
    t = time.perf_counter()
    rep = A.analyze_sources(a.sources, sp_tweaks=a.sp_tweaks, link_change=a.link_change,
                            max_blocks=a.max_blocks, log=lambda m: print(m, file=sys.stderr))
    if a.json:
        os.makedirs(os.path.dirname(os.path.abspath(a.json)), exist_ok=True)
        with open(a.json, "w") as f:
            json.dump(rep, f, separators=(",", ":"))
    if a.md:
        with open(a.md, "w") as f:
            f.write(report_md.render(rep))
    if a.summary:
        small = dict(rep, blocks=[{"summary": b["summary"]} for b in rep["blocks"]],
                     clusters=[{k: v for k, v in c.items() if k != "graph"} for c in rep["clusters"][:20]])
        with open(a.summary, "w") as f:
            json.dump(small, f, indent=1)
    out = {"totals": rep["totals"], "blocks": []}
    for b in rep["blocks"]:
        s = b["summary"]
        out["blocks"].append({k: s.get(k) for k in (
            "source", "height", "hash", "tx_count", "merkle_root_ok", "witness_commitment_ok",
            "total_fees", "coinbase_matches_fees", "fee_rate", "heuristic_tx_hits", "coinjoin_patterns",
            "bip352", "timing_ms")})
    out["wall_ms"] = round((time.perf_counter() - t) * 1000, 1)
    if a.json:
        out["json"] = os.path.abspath(a.json)
    print(json.dumps(out, indent=1))
    return 0


def cmd_serve(a):
    from sherlock.web.server import serve
    port = a.port or int(os.environ.get("PORT", "8352"))
    reports = []
    for p in a.report or []:
        with open(p) as f:
            reports.append((os.path.basename(p), json.load(f)))
    sources = a.sources or ([] if reports else [str(h) for h in fetch.cached_heights()])
    if sources:
        print(f"analyzing {len(sources)} source(s) ...", file=sys.stderr)
        reports.append(("live: " + ", ".join(sources), A.analyze_sources(sources, sp_tweaks=a.sp_tweaks)))
    serve(reports, port=port, host=a.host)
    return 0


def _point_from_hex(h):
    from keyforge.secp256k1 import Point
    return Point.parse(bytes.fromhex(h))


def cmd_sp_address(a):
    from keyforge.secp256k1 import g_mul
    b_scan = int(a.scan_key, 16)
    B_spend = g_mul(int(a.spend_key, 16)) if a.spend_key else _point_from_hex(a.spend_pub)
    out = {"address": sp.make_address(b_scan, B_spend, None, a.hrp)}
    if a.label:
        out["labeled"] = {str(m): sp.make_address(b_scan, B_spend, m, a.hrp) for m in a.label}
    print(json.dumps(out, indent=1))
    return 0


def cmd_sp_send(a):
    keys, outpoints = [], []
    for item in a.input:
        parts = item.split(":")
        if len(parts) not in (3, 4):
            return _err("bad_input", f"expected TXID:VOUT:PRIVKEY[:taproot], got {item!r}")
        txid, vout, key = parts[:3]
        outpoints.append(bytes.fromhex(txid)[::-1] + int(vout).to_bytes(4, "little"))
        keys.append((int(key, 16), len(parts) == 4 and parts[3] == "taproot"))
    for item in a.outpoint or []:
        txid, vout = item.split(":")
        outpoints.append(bytes.fromhex(txid)[::-1] + int(vout).to_bytes(4, "little"))
    outs = sp.create_outputs(keys, outpoints, a.recipient)
    print(json.dumps({"outputs": [{"recipient": r, "xonly_output_key": x,
                                   "script_pubkey": "5120" + x} for r, x in outs]}, indent=1))
    return 0


def _views_from_args(a):
    if a.tx:
        with open(a.tx) as f:
            d = json.load(f)
        tx = parse_tx_hex(d["hex"])
        pv = [None if p is None else (p[0], bytes.fromhex(p[1])) for p in d["prevouts"]]
        return [TxView(tx, pv)]
    h = int(a.block)
    block = parse_block(fetch.load_block_bytes(h))
    res = A.PrevoutResolver()
    res.add_cache(fetch.load_prevouts(h))
    return [TxView(tx, res.for_tx(tx), i) for i, tx in enumerate(block.txs)]


def cmd_sp_scan(a):
    from keyforge.secp256k1 import g_mul
    b_scan = int(a.scan_key, 16)
    B_spend = g_mul(int(a.spend_key, 16)) if a.spend_key else _point_from_hex(a.spend_pub)
    labels = sorted(set([0] + (a.label or [])))
    t = time.perf_counter()
    views = _views_from_args(a)
    found, eligible = [], 0
    for v in views:
        if sp.tx_tweak_data(v) is None:
            continue
        eligible += 1
        for o in sp.scan_tx(v, b_scan, B_spend, labels):
            o["txid"] = v.txid
            found.append(o)
    print(json.dumps({"scanned_txs": len(views), "eligible_txs": eligible, "found": found,
                      "ms": round((time.perf_counter() - t) * 1000, 1)}, indent=1))
    return 0


def cmd_fetch(a):
    for x in a.items:
        if len(x) == 64:
            fetch.fetch_tx(x, log=lambda m: print(m, file=sys.stderr))
        else:
            fetch.fetch_block(int(x), log=lambda m: print(m, file=sys.stderr))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="sherlock", description="Bitcoin chain-analysis engine (educational).")
    sub = p.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("analyze", help="analyze blocks and write a JSON report")
    q.add_argument("sources", nargs="+", help="block .hex/.bin(.gz) file, blk*.dat file, or cached height")
    q.add_argument("--json", help="write the full report here")
    q.add_argument("--md", help="write a Markdown report here")
    q.add_argument("--summary", help="write block summaries and top clusters only (small JSON)")
    q.add_argument("--sp-tweaks", action="store_true", help="compute BIP352 tweaks for eligible txs")
    q.add_argument("--link-change", action="store_true", help="also cluster confident change outputs")
    q.add_argument("--max-blocks", type=int, help="stop after N blocks (useful for big blk files)")
    q.set_defaults(fn=cmd_analyze)

    q = sub.add_parser("serve", help="serve the web report")
    q.add_argument("sources", nargs="*", help="sources to analyze at startup (default: all cached blocks)")
    q.add_argument("--report", action="append", help="load a JSON report written by analyze")
    q.add_argument("--port", type=int, help="port (default $PORT or 8352)")
    q.add_argument("--host", default="127.0.0.1")
    q.add_argument("--sp-tweaks", action="store_true")
    q.set_defaults(fn=cmd_serve)

    q = sub.add_parser("sp-address", help="make a silent payment address from test keys")
    q.add_argument("--scan-key", required=True)
    g = q.add_mutually_exclusive_group(required=True)
    g.add_argument("--spend-key")
    g.add_argument("--spend-pub")
    q.add_argument("--label", type=int, action="append")
    q.add_argument("--hrp", default="sp", choices=sorted(sp.HRPS))
    q.set_defaults(fn=cmd_sp_address)

    q = sub.add_parser("sp-send", help="derive silent payment outputs (test keys only)")
    q.add_argument("--input", action="append", required=True, help="TXID:VOUT:PRIVKEY[:taproot] (eligible input)")
    q.add_argument("--outpoint", action="append", help="TXID:VOUT of an extra input without a usable key")
    q.add_argument("--recipient", action="append", required=True)
    q.set_defaults(fn=cmd_sp_send)

    q = sub.add_parser("sp-scan", help="scan a tx or a cached block for silent payments")
    q.add_argument("--scan-key", required=True)
    g = q.add_mutually_exclusive_group(required=True)
    g.add_argument("--spend-key")
    g.add_argument("--spend-pub")
    g = q.add_mutually_exclusive_group(required=True)
    g.add_argument("--tx", help="JSON file with 'hex' and 'prevouts' (data/txs format)")
    g.add_argument("--block", help="cached block height")
    q.add_argument("--label", type=int, action="append", help="label m to check (0 = change is always checked)")
    q.set_defaults(fn=cmd_sp_scan)

    q = sub.add_parser("fetch", help="cache blocks or txs from mempool.space (read-only)")
    q.add_argument("items", nargs="+")
    q.set_defaults(fn=cmd_fetch)

    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except FileNotFoundError as e:
        return _err("not_found", e)
    except sp.SilentPaymentError as e:
        return _err("silent_payment", e)
    except (ValueError, KeyError) as e:
        return _err("invalid_input", e)


if __name__ == "__main__":
    sys.exit(main())
