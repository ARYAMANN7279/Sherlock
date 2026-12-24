"""Script helpers: output and input types, push parsing, addresses.

Output types use the names mempool.space and Core use: p2pkh, p2sh, p2wpkh,
p2wsh, p2tr, p2pk, multisig (bare), op_return, p2a (pay-to-anchor),
witness_unknown, nonstandard.

Input types are inferred from the prevout script plus scriptSig and witness,
so nested segwit (p2sh-p2wpkh, p2sh-p2wsh) and taproot key path vs script
path can be told apart.
"""

from typing import List, Optional, Tuple

from keyforge import address as kaddr

OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x00, 0x4C, 0x4D, 0x4E
OP_1NEGATE, OP_1, OP_16 = 0x4F, 0x51, 0x60
OP_IF, OP_ENDIF, OP_RETURN, OP_CHECKMULTISIG = 0x63, 0x68, 0x6A, 0xAE

P2A_SCRIPT = bytes.fromhex("51024e73")


def iter_ops(script: bytes):
    """Yield (opcode, push_data or None). Raises ValueError on a truncated push."""
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if op <= 0x4B:
            size = op
        elif op == OP_PUSHDATA1:
            if i + 1 > n:
                raise ValueError("truncated PUSHDATA1")
            size = script[i]
            i += 1
        elif op == OP_PUSHDATA2:
            if i + 2 > n:
                raise ValueError("truncated PUSHDATA2")
            size = int.from_bytes(script[i:i + 2], "little")
            i += 2
        elif op == OP_PUSHDATA4:
            if i + 4 > n:
                raise ValueError("truncated PUSHDATA4")
            size = int.from_bytes(script[i:i + 4], "little")
            i += 4
        else:
            yield op, None
            continue
        if i + size > n:
            raise ValueError("push past end of script")
        yield op, script[i:i + size]
        i += size


def pushes(script: bytes) -> Optional[List[bytes]]:
    """All pushes if the script is push-only, else None."""
    out = []
    try:
        for op, data in iter_ops(script):
            if data is not None:
                out.append(data)
            elif op == OP_0:
                out.append(b"")
            elif OP_1 <= op <= OP_16 or op == OP_1NEGATE:
                out.append(bytes([op - 0x50]) if op != OP_1NEGATE else b"\x81")
            else:
                return None
    except ValueError:
        return None
    return out


def output_type(spk: bytes) -> str:
    if spk == P2A_SCRIPT:
        return "p2a"
    kind, payload = kaddr.classify(spk)
    if kind == "witness":
        ver, prog = payload
        if ver == 0 and len(prog) == 20:
            return "p2wpkh"
        if ver == 0 and len(prog) == 32:
            return "p2wsh"
        if ver == 1 and len(prog) == 32:
            return "p2tr"
        return "witness_unknown"
    if kind in ("p2pkh", "p2sh", "p2pk", "op_return"):
        return kind
    if spk and spk[-1] == OP_CHECKMULTISIG and OP_1 <= spk[0] <= OP_16:
        return "multisig"
    return "nonstandard"


def witness_version(spk: bytes) -> Optional[int]:
    kind, payload = kaddr.classify(spk)
    return payload[0] if kind == "witness" else None


def address(spk: bytes, network: str = "main") -> Optional[str]:
    """Address string, or None for scripts without one (op_return, p2pk, bare multisig...)."""
    t = output_type(spk)
    if t in ("p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr", "witness_unknown", "p2a"):
        try:
            return kaddr.script_to_address(spk, network)
        except ValueError:
            return None
    return None


def script_id(spk: bytes, network: str = "main") -> str:
    """Stable id for clustering: the address if there is one, else 'spk:<hex>'."""
    a = address(spk, network)
    return a if a else "spk:" + spk.hex()


def taproot_annex_split(witness: List[bytes]) -> Tuple[List[bytes], Optional[bytes]]:
    if len(witness) >= 2 and witness[-1][:1] == b"\x50":
        return witness[:-1], witness[-1]
    return witness, None


def input_type(prev_spk: Optional[bytes], script_sig: bytes, witness: List[bytes]) -> str:
    """Spend type of an input. Falls back to guessing from scriptSig/witness without a prevout."""
    if prev_spk is not None:
        t = output_type(prev_spk)
        if t == "p2sh":
            ps = pushes(script_sig) or []
            redeem = ps[-1] if ps else b""
            rt = output_type(redeem) if redeem else ""
            if rt == "p2wpkh":
                return "p2sh-p2wpkh"
            if rt == "p2wsh":
                return "p2sh-p2wsh"
            return "p2sh"
        if t == "p2tr":
            stack, _ = taproot_annex_split(witness)
            return "p2tr-script" if len(stack) > 1 else "p2tr-key"
        return t
    # No prevout: guess from the shape of the spend.
    if witness:
        if not script_sig:
            if len(witness) == 2 and len(witness[1]) == 33:
                return "p2wpkh"
            if len(witness) == 1 and len(witness[0]) in (64, 65):
                return "p2tr-key"
            return "witness_other"
        return "p2sh-segwit"
    ps = pushes(script_sig)
    if ps and len(ps) == 2 and len(ps[1]) in (33, 65):
        return "p2pkh"
    return "unknown"


def disasm(script: bytes) -> str:
    """Short disassembly, enough for the web report."""
    names = {0x00: "OP_0", 0x4F: "OP_1NEGATE", 0x63: "OP_IF", 0x67: "OP_ELSE", 0x68: "OP_ENDIF",
             0x69: "OP_VERIFY", 0x6A: "OP_RETURN", 0x75: "OP_DROP", 0x76: "OP_DUP", 0x87: "OP_EQUAL",
             0x88: "OP_EQUALVERIFY", 0xA9: "OP_HASH160", 0xAC: "OP_CHECKSIG", 0xAD: "OP_CHECKSIGVERIFY",
             0xAE: "OP_CHECKMULTISIG", 0xBA: "OP_CHECKSIGADD", 0xB1: "OP_CHECKLOCKTIMEVERIFY",
             0xB2: "OP_CHECKSEQUENCEVERIFY", 0x5D: "OP_13"}
    out = []
    try:
        for op, data in iter_ops(script):
            if data is not None:
                out.append(data.hex() if data else "OP_0")
            elif OP_1 <= op <= OP_16:
                out.append(f"OP_{op - 0x50}")
            else:
                out.append(names.get(op, f"OP_UNKNOWN_{op:02x}"))
    except ValueError as e:
        out.append(f"[error: {e}]")
    return " ".join(out)
