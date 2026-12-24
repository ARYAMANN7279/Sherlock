"""Analysis model: a transaction plus everything known about its inputs.

TxView wraps a parsed Tx with resolved prevouts (value and scriptPubKey per
input, None when unknown), input and output types, address ids, fee and fee
rate. Heuristics only read TxView objects, so they work the same on a real
block, a blk file or a hand-made test transaction.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import script as S
from .parse import Tx


# Scripts that nobody owns: OP_RETURN (unspendable) and pay-to-anchor (anyone
# can spend it). They get no owner id, so the address heuristics and the
# clusters never treat them as one entity. Without this, every P2A output
# (all share bc1pfeessrawgf) would look like one heavily reused address.
NO_OWNER = {"op_return", "p2a"}


def owner_id(spk, network: str = "main"):
    if spk is None or S.output_type(spk) in NO_OWNER:
        return None
    return S.script_id(spk, network)


@dataclass
class Finding:
    heuristic: str          # module id, e.g. "change"
    label: str              # short machine label, e.g. "change_output"
    confidence: float       # 0..1, how much we trust this finding
    explanation: str        # one plain sentence for humans
    details: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return {"heuristic": self.heuristic, "label": self.label,
                "confidence": round(self.confidence, 2), "explanation": self.explanation,
                "details": self.details}


class TxView:
    __slots__ = ("tx", "index", "prevouts", "in_types", "out_types", "in_ids", "out_ids",
                 "in_values", "out_values", "fee", "network", "findings", "tags")

    def __init__(self, tx: Tx, prevouts: Optional[List[Optional[Tuple[int, bytes]]]] = None,
                 index: int = 0, network: str = "main"):
        self.tx = tx
        self.index = index
        self.network = network
        if prevouts is None:
            prevouts = [None] * len(tx.vin)
        if len(prevouts) != len(tx.vin):
            raise ValueError(f"{tx.txid}: {len(prevouts)} prevouts for {len(tx.vin)} inputs")
        self.prevouts = prevouts
        self.in_types = []
        self.in_ids = []
        self.in_values = []
        for txin, p in zip(tx.vin, prevouts):
            if tx.is_coinbase:
                self.in_types.append("coinbase")
                self.in_ids.append(None)
                self.in_values.append(None)
                continue
            spk = p[1] if p else None
            self.in_types.append(S.input_type(spk, txin.script_sig, txin.witness))
            self.in_ids.append(owner_id(spk, network))
            self.in_values.append(p[0] if p else None)
        self.out_types = [S.output_type(o.script_pubkey) for o in tx.vout]
        self.out_ids = [owner_id(o.script_pubkey, network) for o in tx.vout]
        self.out_values = [o.value for o in tx.vout]
        self.fee = None
        if not tx.is_coinbase and all(v is not None for v in self.in_values):
            self.fee = sum(self.in_values) - sum(self.out_values)
        self.findings: List[Finding] = []
        self.tags = set()  # cross-heuristic flags, e.g. "coinjoin"

    # ---- convenience ----
    @property
    def txid(self) -> str:
        return self.tx.txid

    @property
    def is_coinbase(self) -> bool:
        return self.tx.is_coinbase

    @property
    def prevouts_known(self) -> bool:
        return self.is_coinbase or all(p is not None for p in self.prevouts)

    @property
    def feerate(self) -> Optional[float]:
        return None if self.fee is None else self.fee / self.tx.vsize

    def spend_outputs(self):
        """(index, value, type, id) for outputs that pay someone (no OP_RETURN, no P2A anchor)."""
        return [(i, v, t, a) for i, (v, t, a) in enumerate(zip(self.out_values, self.out_types, self.out_ids))
                if t not in NO_OWNER]

    def base_in_type(self, i: int) -> str:
        """Input type collapsed to the output family it spends (p2tr-key -> p2tr)."""
        t = self.in_types[i]
        if t.startswith("p2tr"):
            return "p2tr"
        if t.startswith("p2sh"):
            return "p2sh"
        return t

    def add(self, f: Finding):
        self.findings.append(f)


@dataclass
class Context:
    """Data shared by all heuristics while analyzing one batch of blocks."""
    height: Optional[int] = None
    # address id -> number of times seen as an output before the current tx
    seen_outputs: Dict[str, int] = field(default_factory=dict)
    # address id -> number of times seen spending (as an input)
    seen_inputs: Dict[str, int] = field(default_factory=dict)
    # per-module scratch space (e.g. peeling chain lengths)
    extra: Dict[str, dict] = field(default_factory=dict)
