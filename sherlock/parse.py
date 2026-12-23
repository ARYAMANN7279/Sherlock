"""Raw block and transaction parsing, standard library only.

Wire format reminders:
  tx      = version(4) [marker 00, flag 01] vin_count vin* vout_count vout* [witness*] locktime(4)
  vin     = prev_txid(32, little endian) prev_vout(4) script_len scriptSig sequence(4)
  vout    = value(8) script_len scriptPubKey
  witness = item_count (item_len item)* , one stack per input
  block   = header(80) tx_count tx*

txid  = hash256 of the tx without marker, flag and witness (legacy serialization)
wtxid = hash256 of the full serialization (equals txid for non-segwit txs)
weight = 3 * base_size + total_size (BIP141), vsize = ceil(weight / 4)
"""

from dataclasses import dataclass, field
from typing import List, Optional

from keyforge.hashes import hash256

MAX_MONEY = 21_000_000 * 100_000_000


class ParseError(ValueError):
    pass


class Reader:
    """A cursor over bytes. Raises ParseError when reading past the end."""

    __slots__ = ("buf", "pos")

    def __init__(self, buf: bytes, pos: int = 0):
        self.buf = buf
        self.pos = pos

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.buf):
            raise ParseError(f"unexpected end of data at offset {self.pos} (wanted {n} bytes)")
        b = self.buf[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return int.from_bytes(self.read(4), "little")

    def i32(self) -> int:
        return int.from_bytes(self.read(4), "little", signed=True)

    def u64(self) -> int:
        return int.from_bytes(self.read(8), "little")

    def varint(self) -> int:
        """CompactSize. Non-canonical encodings are rejected like Core does."""
        b = self.u8()
        if b < 0xFD:
            return b
        if b == 0xFD:
            v = int.from_bytes(self.read(2), "little")
            if v < 0xFD:
                raise ParseError("non-canonical varint")
        elif b == 0xFE:
            v = int.from_bytes(self.read(4), "little")
            if v <= 0xFFFF:
                raise ParseError("non-canonical varint")
        else:
            v = int.from_bytes(self.read(8), "little")
            if v <= 0xFFFFFFFF:
                raise ParseError("non-canonical varint")
        return v

    def varbytes(self) -> bytes:
        return self.read(self.varint())

    @property
    def remaining(self) -> int:
        return len(self.buf) - self.pos


def ser_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


@dataclass
class TxIn:
    prev_txid: bytes          # 32 bytes, internal (little endian) order
    prev_vout: int
    script_sig: bytes
    sequence: int
    witness: List[bytes] = field(default_factory=list)

    @property
    def prev_txid_hex(self) -> str:
        return self.prev_txid[::-1].hex()

    @property
    def is_coinbase(self) -> bool:
        return self.prev_txid == b"\x00" * 32 and self.prev_vout == 0xFFFFFFFF

    def outpoint(self) -> bytes:
        """Serialized outpoint (txid LE + vout LE), as used by BIP352."""
        return self.prev_txid + self.prev_vout.to_bytes(4, "little")


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes


@dataclass
class Tx:
    version: int
    vin: List[TxIn]
    vout: List[TxOut]
    locktime: int
    segwit: bool
    txid: str = ""
    wtxid: str = ""
    base_size: int = 0
    total_size: int = 0

    @property
    def weight(self) -> int:
        return self.base_size * 3 + self.total_size

    @property
    def vsize(self) -> int:
        return (self.weight + 3) // 4

    @property
    def is_coinbase(self) -> bool:
        return len(self.vin) == 1 and self.vin[0].is_coinbase

    def serialize(self, with_witness: bool = True) -> bytes:
        use_wit = with_witness and self.segwit
        out = [self.version.to_bytes(4, "little", signed=True)]
        if use_wit:
            out.append(b"\x00\x01")
        out.append(ser_varint(len(self.vin)))
        for i in self.vin:
            out += [i.prev_txid, i.prev_vout.to_bytes(4, "little"),
                    ser_varint(len(i.script_sig)), i.script_sig, i.sequence.to_bytes(4, "little")]
        out.append(ser_varint(len(self.vout)))
        for o in self.vout:
            out += [o.value.to_bytes(8, "little"), ser_varint(len(o.script_pubkey)), o.script_pubkey]
        if use_wit:
            for i in self.vin:
                out.append(ser_varint(len(i.witness)))
                for item in i.witness:
                    out += [ser_varint(len(item)), item]
        out.append(self.locktime.to_bytes(4, "little"))
        return b"".join(out)

    def signals_rbf(self) -> bool:
        """BIP125: any input with nSequence < 0xfffffffe opts in."""
        return any(i.sequence < 0xFFFFFFFE for i in self.vin)


def parse_tx(r: Reader) -> Tx:
    """Parse one transaction at the reader's position."""
    start = r.pos
    version = r.i32()
    segwit = False
    if r.remaining >= 2 and r.buf[r.pos] == 0 and r.buf[r.pos + 1] != 0:
        # marker 0x00 then flag. An empty vin list is impossible in a valid
        # tx, so 0x00 here can only mean the segwit marker.
        r.pos += 1
        flag = r.u8()
        if flag != 1:
            raise ParseError(f"unknown segwit flag {flag}")
        segwit = True
    vin_start = r.pos
    n_in = r.varint()
    if n_in == 0:
        raise ParseError("transaction has no inputs")
    vin = []
    for _ in range(n_in):
        txid = r.read(32)
        vout = r.u32()
        ss = r.varbytes()
        seq = r.u32()
        vin.append(TxIn(txid, vout, ss, seq))
    n_out = r.varint()
    vout = []
    for _ in range(n_out):
        value = r.u64()
        if value > MAX_MONEY:
            raise ParseError("output value above 21M BTC")
        vout.append(TxOut(value, r.varbytes()))
    outs_end = r.pos
    if segwit:
        for i in vin:
            n_items = r.varint()
            i.witness = [r.varbytes() for _ in range(n_items)]
        if all(not i.witness for i in vin):
            raise ParseError("segwit marker set but all witnesses are empty")
    lock_start = r.pos
    locktime = r.u32()
    end = r.pos
    raw = r.buf[start:end]
    if segwit:
        legacy = (r.buf[start:start + 4] + r.buf[vin_start:outs_end] + r.buf[lock_start:end])
    else:
        legacy = raw
    tx = Tx(version, vin, vout, locktime, segwit)
    tx.txid = hash256(legacy)[::-1].hex()
    tx.wtxid = hash256(raw)[::-1].hex() if segwit else tx.txid
    tx.base_size = len(legacy)
    tx.total_size = len(raw)
    return tx


def parse_tx_hex(h: str) -> Tx:
    r = Reader(bytes.fromhex(h.strip()))
    tx = parse_tx(r)
    if r.remaining:
        raise ParseError(f"{r.remaining} trailing bytes after transaction")
    return tx


@dataclass
class BlockHeader:
    version: int
    prev_hash: str
    merkle_root: str
    time: int
    bits: int
    nonce: int
    hash: str

    @property
    def target(self) -> int:
        exp, mant = self.bits >> 24, self.bits & 0xFFFFFF
        return mant << (8 * (exp - 3)) if exp > 3 else mant >> (8 * (3 - exp))

    def pow_ok(self) -> bool:
        return int(self.hash, 16) <= self.target


def parse_header(b: bytes) -> BlockHeader:
    if len(b) != 80:
        raise ParseError("block header must be 80 bytes")
    r = Reader(b)
    return BlockHeader(
        version=r.i32(), prev_hash=r.read(32)[::-1].hex(), merkle_root=r.read(32)[::-1].hex(),
        time=r.u32(), bits=r.u32(), nonce=r.u32(), hash=hash256(b)[::-1].hex())


@dataclass
class Block:
    header: BlockHeader
    txs: List[Tx]
    size: int

    @property
    def weight(self) -> int:
        # header and tx count are non-witness data, counted 4x
        n = len(ser_varint(len(self.txs)))
        return (80 + n) * 4 + sum(t.weight for t in self.txs)

    def computed_merkle_root(self) -> str:
        return merkle_root([bytes.fromhex(t.txid)[::-1] for t in self.txs])[::-1].hex()

    def witness_commitment_ok(self) -> Optional[bool]:
        """Check the BIP141 commitment in the coinbase. None if there is no segwit tx."""
        if not any(t.segwit for t in self.txs[1:]):
            return None
        cb = self.txs[0]
        commit = None
        for o in cb.vout:  # the last matching output counts
            s = o.script_pubkey
            if len(s) >= 38 and s[:6] == bytes.fromhex("6a24aa21a9ed"):
                commit = s[6:38]
        if commit is None or not cb.vin[0].witness:
            return False
        nonce = cb.vin[0].witness[0]
        leaves = [b"\x00" * 32] + [bytes.fromhex(t.wtxid)[::-1] for t in self.txs[1:]]
        return hash256(merkle_root(leaves) + nonce) == commit

    def bip34_height(self) -> Optional[int]:
        """Height pushed first in the coinbase scriptSig (BIP34, blocks >= 227931)."""
        ss = self.txs[0].vin[0].script_sig
        if not ss:
            return None
        n = ss[0]
        if 1 <= n <= 8 and len(ss) > n:
            return int.from_bytes(ss[1:1 + n], "little")
        if 0x51 <= n <= 0x60:  # OP_1..OP_16
            return n - 0x50
        return None


def merkle_root(leaves: List[bytes]) -> bytes:
    """Bitcoin merkle root over 32-byte hashes (internal order), odd last one doubled."""
    if not leaves:
        raise ValueError("no leaves")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def parse_block(b: bytes) -> Block:
    if len(b) < 81:
        raise ParseError("block too short")
    header = parse_header(b[:80])
    r = Reader(b, 80)
    n = r.varint()
    txs = [parse_tx(r) for _ in range(n)]
    if r.remaining:
        raise ParseError(f"{r.remaining} trailing bytes after block")
    if not txs or not txs[0].is_coinbase:
        raise ParseError("first transaction is not a coinbase")
    return Block(header, txs, len(b))


def block_subsidy(height: int) -> int:
    halvings = height // 210_000
    return 0 if halvings >= 64 else (50 * 100_000_000) >> halvings
