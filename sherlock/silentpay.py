"""BIP352 silent payments: addresses, sending, scanning, labels.

A silent payment address publishes two keys, B_scan and B_spend. The sender
derives a fresh taproot output for the receiver from the sender's own input
keys, so nothing links the payments on chain and no interaction is needed:

  a          = sum of the sender's eligible input private keys
               (taproot keys negated first if their point has odd y)
  A          = a*G  (the receiver computes it as the sum of input public keys)
  input_hash = hash_BIP0352/Inputs(smallest_outpoint || ser_P(A))
  shared     = input_hash * a * B_scan  ==  input_hash * b_scan * A   (ECDH)
  t_k        = hash_BIP0352/SharedSecret(ser_P(shared) || ser_32(k))
  P_k        = B_spend + t_k*G           k = 0, 1, 2 ... per output to that receiver

Labels let one receiver tell payments apart: B_m = B_spend + hash_BIP0352/Label(
ser_256(b_scan) || ser_32(m))*G, with m = 0 reserved for change.

Spec: https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki
Test vectors: vectors/bip352-send-and-receive.json, bitcoin/bips commit
f2e3928d6b67712c05f50b615e020e9f67cce71f (10 Nov 2026), checked in tests.

Educational code built on keyforge (not constant time). BIP test keys only.
"""

from typing import Dict, List, Optional, Sequence, Tuple

from keyforge import bech32
from keyforge.hashes import hash160, tagged_hash
from keyforge.secp256k1 import INF, N, Point, g_mul, lift_x

from . import script as S

K_MAX = 2323  # per-group recipient limit
NUMS_H = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
HRPS = {"sp": "main", "tsp": "test", "sprt": "regtest"}
MAX_ADDRESS_LEN = 1023


class SilentPaymentError(ValueError):
    pass


def ser32(k: int) -> bytes:
    return k.to_bytes(4, "big")


def ser256(k: int) -> bytes:
    return k.to_bytes(32, "big")


def _scalar(h: bytes, what: str) -> int:
    v = int.from_bytes(h, "big")
    if v == 0 or v >= N:
        raise SilentPaymentError(f"{what} is not a valid scalar")
    return v


def _compressed(b: bytes) -> Optional[Point]:
    """Parse a 33-byte compressed key, None if it is not one."""
    if len(b) != 33 or b[0] not in (2, 3):
        return None
    try:
        return Point.parse(b)
    except ValueError:
        return None


# ---------------- addresses ----------------

def encode_address(B_scan: Point, B_m: Point, hrp: str = "sp", version: int = 0) -> str:
    if not 0 <= version <= 30:
        raise SilentPaymentError("version must be 0..30")
    data = [version] + bech32.convertbits(B_scan.sec() + B_m.sec(), 8, 5)
    return bech32.encode(hrp, data, bech32.BECH32M)


def decode_address(addr: str) -> Tuple[str, int, Point, Point]:
    """Return (hrp, version, B_scan, B_spend). Raises SilentPaymentError."""
    try:
        hrp, data, spec = bech32.decode(addr, max_len=MAX_ADDRESS_LEN)
    except ValueError as e:
        raise SilentPaymentError(f"bad bech32m: {e}") from None
    if spec != bech32.BECH32M:
        raise SilentPaymentError("silent payment addresses use bech32m")
    if hrp not in HRPS:
        raise SilentPaymentError(f"unknown hrp {hrp!r}")
    if not data:
        raise SilentPaymentError("empty data")
    version = data[0]
    if version == 31:
        raise SilentPaymentError("version 31 is reserved")
    try:
        payload = bytes(bech32.convertbits(data[1:], 5, 8, pad=False))
    except ValueError as e:
        raise SilentPaymentError(str(e)) from None
    if version == 0 and len(payload) != 66:
        raise SilentPaymentError("v0 payload must be exactly 66 bytes")
    if len(payload) < 66:
        raise SilentPaymentError("payload shorter than 66 bytes")
    B_scan, B_spend = _compressed(payload[:33]), _compressed(payload[33:66])
    if B_scan is None or B_spend is None:
        raise SilentPaymentError("invalid public key in address")
    return hrp, version, B_scan, B_spend


def label_tweak(b_scan: int, m: int) -> int:
    return _scalar(tagged_hash("BIP0352/Label", ser256(b_scan) + ser32(m)), "label")


def labeled_spend_key(b_scan: int, B_spend: Point, m: int) -> Point:
    return B_spend + g_mul(label_tweak(b_scan, m))


def make_address(b_scan: int, B_spend: Point, label: Optional[int] = None, hrp: str = "sp") -> str:
    B_m = B_spend if label is None else labeled_spend_key(b_scan, B_spend, label)
    return encode_address(g_mul(b_scan), B_m, hrp)


# ---------------- input keys ----------------

def pubkey_from_input(prev_spk: bytes, script_sig: bytes, witness: Sequence[bytes]) -> Optional[Point]:
    """Public key an input contributes to the shared secret, or None if ineligible."""
    kind = S.output_type(prev_spk)
    if kind == "p2pkh":
        # Scan the scriptSig from the end for a 33-byte window that hashes to
        # the key hash. Handles malleated scriptSigs (extra pushes, OP_DROP).
        want = prev_spk[3:23]
        for i in range(len(script_sig), 32, -1):
            window = script_sig[i - 33:i]
            if hash160(window) == want:
                p = _compressed(window)
                if p is not None:
                    return p
        return None
    if kind == "p2sh":
        redeem = script_sig[1:]
        if len(redeem) == 22 and redeem[:2] == b"\x00\x14" and witness:
            return _compressed(witness[-1])
        return None
    if kind == "p2wpkh":
        return _compressed(witness[-1]) if witness else None
    if kind == "p2tr":
        stack, _ = S.taproot_annex_split(list(witness))
        if not stack:
            return None
        if len(stack) > 1:
            cb = stack[-1]
            if len(cb) < 33 or len(cb) > 33 + 32 * 128 or (len(cb) - 33) % 32:
                return None
            if cb[1:33] == NUMS_H:
                return None
        return lift_x(int.from_bytes(prev_spk[2:34], "big"))
    return None


def input_hash(outpoints: Sequence[bytes], A: Point) -> int:
    smallest = min(outpoints)  # byte-wise lexicographic on txid(LE) || vout(LE)
    return _scalar(tagged_hash("BIP0352/Inputs", smallest + A.sec()), "input_hash")


def sum_points(points: Sequence[Point]) -> Point:
    acc = INF
    for p in points:
        acc = acc + p
    return acc


# ---------------- sending ----------------

def create_outputs(input_keys: Sequence[Tuple[int, bool]], outpoints: Sequence[bytes],
                   recipients: Sequence[str]) -> List[Tuple[str, str]]:
    """Derive outputs for silent payment recipients.

    input_keys: (private key, is_taproot) for each eligible input.
    outpoints:  serialized outpoints of ALL inputs (eligible or not).
    Returns [(recipient address, x-only output key hex)] in recipient order.
    Raises SilentPaymentError if the keys sum to zero or a group is too big.
    """
    a = 0
    for d, is_taproot in input_keys:
        if not 0 < d < N:
            raise SilentPaymentError("input private key out of range")
        if is_taproot and not g_mul(d).has_even_y:
            d = N - d
        a = (a + d) % N
    if a == 0:
        raise SilentPaymentError("input private keys sum to zero")
    ih = input_hash(outpoints, g_mul(a))
    groups: Dict[bytes, List[Tuple[int, Point]]] = {}
    scan_points = {}
    for idx, addr in enumerate(recipients):
        _, _, B_scan, B_m = decode_address(addr)
        groups.setdefault(B_scan.sec(), []).append((idx, B_m))
        scan_points[B_scan.sec()] = B_scan
    if any(len(g) > K_MAX for g in groups.values()):
        raise SilentPaymentError(f"more than K_max={K_MAX} recipients share one scan key")
    out: List[Optional[Tuple[str, str]]] = [None] * len(recipients)
    for key, members in groups.items():
        shared = scan_points[key] * (ih * a % N)
        ss = shared.sec()
        for k, (idx, B_m) in enumerate(members):
            t_k = _scalar(tagged_hash("BIP0352/SharedSecret", ss + ser32(k)), "t_k")
            P = B_m + g_mul(t_k)
            out[idx] = (recipients[idx], P.xonly().hex())
    return out


def shared_secret_sender(a_sum: int, ih: int, B_scan: Point) -> Point:
    return B_scan * (ih * a_sum % N)


# ---------------- receiving ----------------

def scan_outputs(b_scan: int, B_spend: Point, A: Point, ih: int, outputs: Sequence[bytes],
                 labels: Optional[Dict[bytes, Tuple[int, int]]] = None) -> List[dict]:
    """Find our outputs among the tx's x-only taproot output keys.

    labels maps ser_P(label*G) -> (m, label tweak). Include m = 0 (change).
    Returns [{"pub_key", "priv_key_tweak", "label"}]; spend with
    d = b_spend + priv_key_tweak.
    """
    shared = A * (ih * b_scan % N)
    ss = shared.sec()
    remaining = list(outputs)
    lifted: Dict[bytes, Optional[Point]] = {}
    found = []
    k = 0
    while k < K_MAX and remaining:
        t_k = _scalar(tagged_hash("BIP0352/SharedSecret", ss + ser32(k)), "t_k")
        P_k = B_spend + g_mul(t_k)
        x = P_k.xonly()
        match = None
        if x in remaining:
            match = (x, t_k, None, P_k)
        elif labels:
            for out in remaining:
                if out not in lifted:
                    lifted[out] = lift_x(int.from_bytes(out, "big"))
                O = lifted[out]
                if O is None:
                    continue
                for cand in (O, -O):
                    diff = cand - P_k
                    if diff.is_infinity:
                        continue
                    hit = labels.get(diff.sec())
                    if hit:
                        m, tweak = hit
                        match = (out, (t_k + tweak) % N, m, P_k + diff)
                        break
                if match:
                    break
        if not match:
            break
        out, tweak, m, P = match
        remaining.remove(out)
        found.append({"pub_key": P.xonly().hex(), "priv_key_tweak": ser256(tweak).hex(), "label": m})
        k += 1
    return found


def label_table(b_scan: int, ms: Sequence[int]) -> Dict[bytes, Tuple[int, int]]:
    table = {}
    for m in ms:
        t = label_tweak(b_scan, m)
        table[g_mul(t).sec()] = (m, t)
    return table


# ---------------- real transactions ----------------

def tx_tweak_data(view) -> Optional[dict]:
    """For a real tx: A, input_hash and the tweak ih*A that light clients scan with.

    Returns None if the tx is not eligible (no taproot output, no eligible
    input, spends a witness v2+ output, unknown prevouts, or A = infinity).
    """
    tx = view.tx
    if view.is_coinbase or not view.prevouts_known:
        return None
    taproot_outs = [o.script_pubkey[2:34] for o, t in zip(tx.vout, view.out_types) if t == "p2tr"]
    if not taproot_outs:
        return None
    keys = []
    for txin, (value, spk) in zip(tx.vin, view.prevouts):
        wv = S.witness_version(spk)
        if wv is not None and wv > 1:
            return None
        p = pubkey_from_input(spk, txin.script_sig, txin.witness)
        if p is not None:
            keys.append(p)
    if not keys:
        return None
    A = sum_points(keys)
    if A.is_infinity:
        return None
    try:
        ih = input_hash([i.outpoint() for i in tx.vin], A)
    except SilentPaymentError:
        return None
    return {"A": A, "input_hash": ih, "tweak": (A * ih).sec().hex(), "taproot_outputs": taproot_outs,
            "eligible_inputs": len(keys)}


def scan_tx(view, b_scan: int, B_spend: Point, labels_m: Sequence[int] = (0,)) -> List[dict]:
    """Scan one real tx for outputs belonging to (b_scan, B_spend)."""
    d = tx_tweak_data(view)
    if d is None:
        return []
    return scan_outputs(b_scan, B_spend, d["A"], d["input_hash"], d["taproot_outputs"],
                        label_table(b_scan, labels_m) if labels_m else None)
