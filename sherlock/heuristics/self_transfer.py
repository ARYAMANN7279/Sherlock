"""Self-transfer detection.

A self-transfer moves coins between addresses of the same wallet; nobody is
paid. Two cases:
  self_transfer           every spendable output goes back to an address that
                          is also an input. Certain from the chain. Conf 0.95.
  possible_self_transfer  one output only, its script type equals the type of
                          every input, and the output address is fresh (not
                          seen before). Typical wallet sweep or internal move,
                          but it could also be an exact-amount payment. Conf 0.4.

Limits: the second case is weak on its own; a payment that uses all coins
("send max") has the same shape.
"""

from ..model import Finding

ID = "self_transfer"
NAME = "Self-transfer"


def run(view, ctx):
    if view.is_coinbase:
        return
    outs = view.spend_outputs()
    if not outs:
        return
    in_ids = {a for a in view.in_ids if a is not None}
    if in_ids and all(a in in_ids for _, _, _, a in outs):
        view.add(Finding(ID, "self_transfer", 0.95,
                         "Every output goes back to one of the input addresses, so no one else is paid.",
                         {"outputs": len(outs)}))
        view.tags.add("self_transfer")
        return
    if len(outs) == 1 and in_ids:
        _, _, otype, oid = outs[0]
        types = {view.base_in_type(i) for i in range(len(view.tx.vin))}
        fresh = ctx.seen_outputs.get(oid, 0) == 0 and ctx.seen_inputs.get(oid, 0) == 0
        if oid is not None and types == {otype} and fresh:
            view.add(Finding(ID, "possible_self_transfer", 0.4,
                             "All funds move to one fresh address of the same script type, "
                             "which often means a wallet moving its own coins.",
                             {"script_type": otype}))
