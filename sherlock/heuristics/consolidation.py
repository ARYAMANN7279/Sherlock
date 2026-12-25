"""Consolidation and batch-payment detection.

Consolidation: many inputs, one output. Wallets and exchanges merge small
UTXOs when fees are low. Strong ownership signal (it is CIOH plus no payment).
  >= 3 inputs and exactly 1 spendable output. Confidence 0.8, or 0.9 when all
  inputs and the output share one script type.

Batch payment: one sender pays many receivers in one tx (exchanges, pools).
  <= 3 inputs, >= 5 spendable outputs to >= 5 distinct addresses, not tagged
  as a CoinJoin. Confidence 0.7, 0.8 with >= 20 outputs.

Limits: a consolidation into an exchange deposit can be a payment; a batch
can be a payout from a shared pool where inputs belong to the service.
"""

from ..model import Finding

ID = "consolidation"
NAME = "Consolidation and batch payments"


def run(view, ctx):
    if view.is_coinbase:
        return
    outs = view.spend_outputs()
    n_in = len(view.tx.vin)
    if n_in >= 3 and len(outs) == 1:
        types = {view.base_in_type(i) for i in range(n_in)}
        same = len(types) == 1 and outs[0][2] in types
        view.add(Finding(ID, "consolidation", 0.9 if same else 0.8,
                         f"{n_in} inputs are merged into one output, a typical UTXO consolidation.",
                         {"inputs": n_in, "same_script_type": same}))
        return
    if "coinjoin" in view.tags:
        return
    distinct = {a for _, _, _, a in outs if a is not None}
    if n_in <= 3 and len(outs) >= 5 and len(distinct) >= 5:
        view.add(Finding(ID, "batch_payment", 0.8 if len(outs) >= 20 else 0.7,
                         f"{n_in} input(s) pay {len(outs)} outputs, which looks like one sender batching payments.",
                         {"inputs": n_in, "outputs": len(outs), "distinct_addresses": len(distinct)}))
