"""Chain-analysis heuristics. Each module has ID, NAME, run(view, ctx) and
optionally finalize(views, ctx) for a block-level pass.

Order matters: coinjoin tags txs that cioh and change must skip;
change and self_transfer read the seen-address counters before
address_reuse updates them.
"""

from . import (address_reuse, change, cioh, coinjoin, consolidation, feerate, opreturn,
               peeling, self_transfer)

ALL = [coinjoin, cioh, consolidation, self_transfer, change, address_reuse, peeling, opreturn, feerate]
BY_ID = {m.ID: m for m in ALL}
