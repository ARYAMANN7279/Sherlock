"""Markdown version of a report, for people who do not want to open JSON."""


def _sats(v):
    return "n/a" if v is None else f"{v:,} sats"


def render(rep: dict) -> str:
    t = rep["totals"]
    lines = [
        "# Sherlock chain-analysis report", "",
        f"Generated {rep['generated']} by sherlock {rep['version']}.", "",
        f"- Blocks: {t['blocks']}, transactions: {t['transactions']:,}, inputs: {t['inputs']:,}, outputs: {t['outputs']:,}",
        f"- Findings: {t['findings']:,}",
        f"- Clusters (common-input, size >= 2): {t['clusters']:,} covering {t['clustered_addresses']:,} addresses, "
        f"largest {t['largest_cluster']}",
        f"- Total time: {t['total_ms']:.0f} ms", "",
    ]
    for b in rep["blocks"]:
        s = b["summary"]
        fr = s["fee_rate"]
        lines += [
            f"## Block {s['height'] if s['height'] is not None else '?'} ({s['source']})", "",
            f"- Hash `{s['hash']}`",
            f"- Merkle root ok: {s['merkle_root_ok']}, witness commitment ok: {s['witness_commitment_ok']}, PoW ok: {s['pow_ok']}",
            f"- {s['tx_count']:,} txs, {s['size']:,} bytes, weight {s['weight']:,}",
            f"- Fees: {_sats(s['total_fees'])}; coinbase {_sats(s['coinbase_value'])}; subsidy {_sats(s['subsidy'])}; "
            f"coinbase = subsidy + fees: {s['coinbase_matches_fees']}",
        ]
        if fr["count"]:
            lines.append(f"- Fee rate sat/vB: p10 {fr['p10']:.2f}, median {fr['p50']:.2f}, p90 {fr['p90']:.2f}, "
                         f"max {fr['max']:.2f} (vsize-weighted median {fr['vsize_weighted_median']:.2f})")
        lines += ["", "| Output type | Count |", "|---|---|"]
        lines += [f"| {k} | {v:,} |" for k, v in s["output_script_types"].items()]
        lines += ["", "| Heuristic | Txs flagged |", "|---|---|"]
        lines += [f"| {k} | {v:,} |" for k, v in s["heuristic_tx_hits"].items()]
        lines += ["", "| Finding | Count |", "|---|---|"]
        lines += [f"| {k} | {v:,} |" for k, v in s["finding_labels"].items()]
        if s["coinjoin_patterns"]:
            lines += ["", "CoinJoin patterns: " + ", ".join(f"{k} {v}" for k, v in s["coinjoin_patterns"].items())]
        cj = [x for x in b["transactions"] if "coinjoin" in x["tags"]][:10]
        if cj:
            lines += ["", "CoinJoin txs (first 10):", ""]
            lines += [f"- `{x['txid']}` ({x['input_count']} in, {x['output_count']} out)" for x in cj]
        lines.append("")
    if rep["clusters"]:
        lines += ["## Largest clusters", "", "| # | Addresses | Linking txs | Example address |", "|---|---|---|---|"]
        for c in rep["clusters"][:10]:
            lines.append(f"| {c['id']} | {c['size']} | {c['tx_count']} | `{c['addresses'][0]}` |")
    lines += ["", "Heuristics are probabilistic. See README.md for their limits.", ""]
    return "\n".join(lines)
