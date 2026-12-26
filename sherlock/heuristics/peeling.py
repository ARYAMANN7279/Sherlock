"""Peeling chains.

A peeling chain starts with a big coin. Each tx "peels" a small payment off and
sends the large remainder to a new address, which the next tx spends the same
way. Exchanges and mixers paying many users one by one, and stolen-coin
laundering, produce long chains.

  peel_step   1 input, 2 spendable outputs, the larger at least 5x the smaller.
              Alone it is weak (conf 0.3): many ordinary payments look like this.
  peel_chain  the tx is a peel step AND it spends the large output of an earlier
              peel step in the analyzed data. Conf 0.6 at length 2, 0.75 at 3,
              0.85 at 4 or more.

Transactions inside a block are ordered parents first, so one forward pass
finds every chain that lives inside the analyzed blocks.

Limits: chains crossing the edge of the analyzed data are cut, so lengths are
lower bounds. Payment processors also make chains for honest reasons.
"""

from ..model import Finding

ID = "peeling"
NAME = "Peeling chains"
RATIO = 5


def peel_shape(view):
    """Return the vout of the large output if the tx has the peel shape, else None."""
    if view.is_coinbase or len(view.tx.vin) != 1:
        return None
    outs = view.spend_outputs()
    if len(outs) != 2:
        return None
    (i1, v1, _, _), (i2, v2, _, _) = outs
    if v2 > 0 and v1 >= RATIO * v2:
        return i1
    if v1 > 0 and v2 >= RATIO * v1:
        return i2
    return None


def run(view, ctx):
    big = peel_shape(view)
    chains = ctx.extra.setdefault("peel", {})  # txid -> (big_vout, chain_length)
    if big is None:
        return
    length = 1
    txin = view.tx.vin[0]
    parent = chains.get(txin.prev_txid_hex)
    if parent and parent[0] == txin.prev_vout:
        length = parent[1] + 1
    chains[view.txid] = (big, length)
    if length == 1:
        view.add(Finding(ID, "peel_step", 0.3,
                         f"One input split into a large output ({big}) and a small one, the shape of a peel step.",
                         {"large_vout": big}))
    else:
        conf = {2: 0.6, 3: 0.75}.get(length, 0.85)
        view.add(Finding(ID, "peel_chain", conf,
                         f"This tx continues a peeling chain: it spends the large output of the previous "
                         f"peel step (chain length {length} inside the analyzed data).",
                         {"large_vout": big, "chain_length": length, "parent": txin.prev_txid_hex}))
        view.tags.add("peel_chain")
