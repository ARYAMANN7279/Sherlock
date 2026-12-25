"""Address reuse.

Receiving more than once on the same address links all those payments to one
owner for anyone who looks. Within the analyzed data this module reports:
  reuse_in_tx      an output pays one of the tx's own input addresses.
  reused_output    an output pays an address already seen earlier (as an
                   output or as a spent input) in the analyzed blocks.
  reused_input     an input spends from an address that already spent in an
                   earlier tx of the analyzed blocks.
These are facts about the chain, so confidence is 1.0; what they mean for
ownership is up to the reader (exchanges reuse deposit addresses a lot).

This module also updates the seen-address counters in the shared context, so
it must run after every module that reads them (change, self_transfer).

Limits: only the analyzed blocks are known, so reuse with older history is
missed (the real reuse rate is higher than what this reports).
"""

from ..model import Finding

ID = "address_reuse"
NAME = "Address reuse"


def run(view, ctx):
    in_ids = [a for a in view.in_ids if a is not None]
    out_ids = [a for a in view.out_ids if a is not None]
    in_set = set(in_ids)
    in_tx = sorted({a for a in out_ids if a in in_set})
    if in_tx:
        view.add(Finding(ID, "reuse_in_tx", 1.0,
                         "An output pays back to an input address of the same transaction.",
                         {"addresses": in_tx[:20]}))
    seen_out = sorted({a for a in out_ids if a not in in_set
                       and (ctx.seen_outputs.get(a, 0) or ctx.seen_inputs.get(a, 0))})
    if seen_out:
        view.add(Finding(ID, "reused_output", 1.0,
                         f"{len(seen_out)} output address(es) already appeared earlier in the analyzed blocks.",
                         {"addresses": seen_out[:20], "count": len(seen_out)}))
    seen_in = sorted({a for a in in_set if ctx.seen_inputs.get(a, 0)})
    if seen_in:
        view.add(Finding(ID, "reused_input", 1.0,
                         f"{len(seen_in)} input address(es) already spent in an earlier analyzed transaction.",
                         {"addresses": seen_in[:20], "count": len(seen_in)}))
    if in_tx or seen_out or seen_in:
        view.tags.add("address_reuse")
    for a in in_set:
        ctx.seen_inputs[a] = ctx.seen_inputs.get(a, 0) + 1
    for a in set(out_ids):
        ctx.seen_outputs[a] = ctx.seen_outputs.get(a, 0) + 1
