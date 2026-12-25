"""Build synthetic transactions for tests and demos (no signing, no real funds).

    view = craft_view(inputs=[(50_000, spk_a), (70_000, spk_b)],
                      outputs=[(100_000, spk_c), (19_000, spk_a)])

Each input gets a distinct fake prev txid. Witnesses are dummy but have the
right shape for the script type, so input-type detection works.
"""

import hashlib

from keyforge.address import p2pkh_script, p2sh_script, p2tr_script, p2wpkh_script, witness_script

from .model import TxView
from .parse import Reader, Tx, TxIn, TxOut, parse_tx

DUMMY_SIG = b"\x30" + b"\x01" * 70
DUMMY_PUB = b"\x02" + b"\x11" * 32


def spk(kind: str, seed: int) -> bytes:
    """A deterministic scriptPubKey of the given type, different per seed."""
    h = hashlib.sha256(f"{kind}:{seed}".encode()).digest()
    if kind == "p2pkh":
        return p2pkh_script(h[:20])
    if kind == "p2sh":
        return p2sh_script(h[:20])
    if kind == "p2wpkh":
        return witness_script(0, h[:20])
    if kind == "p2wsh":
        return witness_script(0, h)
    if kind == "p2tr":
        return p2tr_script(h)
    if kind == "op_return":
        return b"\x6a" + bytes([len(h)]) + h
    raise ValueError(kind)


def _spend_data(prev_spk: bytes):
    from . import script as S
    t = S.output_type(prev_spk)
    if t == "p2pkh":
        return bytes([len(DUMMY_SIG)]) + DUMMY_SIG + bytes([33]) + DUMMY_PUB, []
    if t == "p2sh":
        redeem = p2wpkh_script(DUMMY_PUB)
        return bytes([len(redeem)]) + redeem, [DUMMY_SIG, DUMMY_PUB]
    if t == "p2wpkh":
        return b"", [DUMMY_SIG, DUMMY_PUB]
    if t == "p2tr":
        return b"", [b"\x01" * 64]
    return b"", [b"\x00"]


def craft_tx(inputs, outputs, version=2, locktime=0, sequence=0xFFFFFFFD, witnesses=None,
             prev_txids=None, seed=0) -> Tx:
    vin = []
    any_wit = False
    for i, (_, prev_spk) in enumerate(inputs):
        ss, wit = _spend_data(prev_spk)
        if witnesses is not None and witnesses[i] is not None:
            wit = witnesses[i]
        any_wit |= bool(wit)
        prev = (prev_txids[i] if prev_txids else hashlib.sha256(f"prev:{seed}:{i}".encode()).digest())
        vout = 0
        if isinstance(prev, tuple):
            prev, vout = prev
        vin.append(TxIn(prev, vout, ss, sequence, wit))
    vout = [TxOut(v, s) for v, s in outputs]
    tx = Tx(version, vin, vout, locktime, any_wit)
    raw = tx.serialize()
    return parse_tx(Reader(raw))  # fills txid, wtxid and sizes


def craft_view(inputs, outputs, **kw) -> TxView:
    tx = craft_tx(inputs, outputs, **kw)
    return TxView(tx, [(v, s) for v, s in inputs])
