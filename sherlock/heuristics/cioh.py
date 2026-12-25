"""Common-input-ownership heuristic (CIOH).

Idea (Nakamoto 2008, section 10): to spend several coins in one transaction
you must sign for all of them, so all inputs most likely belong to one owner.
Every input address of a multi-input tx is linked into one cluster.

Confidence:
  0.9  normal multi-input tx with inputs from two or more addresses
  0.1  the tx was tagged as a CoinJoin (many owners by design): not linked
Inputs that all come from the same address give no new link and no finding.

Limits: CoinJoin, PayJoin (BIP78) and other collaborative txs break it on
purpose. PayJoin cannot be detected from the chain alone, so some links are
wrong; one bad link can merge two big clusters ("cluster collapse").
"""

from ..model import Finding

ID = "cioh"
NAME = "Common-input-ownership"


def run(view, ctx):
    if view.is_coinbase or len(view.tx.vin) < 2:
        return
    ids = [a for a in view.in_ids if a is not None]
    distinct = sorted(set(ids))
    if len(ids) < 2 or len(distinct) < 2:
        return
    if "coinjoin" in view.tags:
        view.add(Finding(ID, "cioh_skipped_coinjoin", 0.1,
                         "Inputs come from several addresses, but this looks like a CoinJoin, "
                         "so they are probably not one owner.", {"input_addresses": len(distinct)}))
        return
    view.add(Finding(ID, "common_input_ownership", 0.9,
                     f"{len(distinct)} input addresses are spent together, so they likely share one owner.",
                     {"input_addresses": distinct[:50], "count": len(distinct)}))
    view.tags.add("cioh_link")
