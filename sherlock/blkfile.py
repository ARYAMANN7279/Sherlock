"""Bitcoin Core blk*.dat files.

A blk file is a list of records:  magic(4) size(4, little endian) block(size)
Blocks are stored in the order they arrived, not by height, and the tail of a
file can be zero padding (Core preallocates in 16 MiB chunks).

Since Bitcoin Core 28.0 the block files are XOR-obfuscated with an 8-byte key
stored in <datadir>/blocks/xor.dat. Byte i of the file (counted from the start
of the file, not of the record) is XORed with key[i % 8]. An all-zero key means
no obfuscation (that is what older nodes and -blocksxor=0 give).
"""

import os
from typing import Iterator, Optional, Tuple

MAGIC = {
    "main": bytes.fromhex("f9beb4d9"),
    "testnet3": bytes.fromhex("0b110907"),
    "testnet4": bytes.fromhex("1c163f28"),
    "signet": bytes.fromhex("0a03cf40"),
    "regtest": bytes.fromhex("fabfb5da"),
}
_BY_MAGIC = {v: k for k, v in MAGIC.items()}


def xor_bytes(data: bytes, key: bytes, offset: int = 0) -> bytes:
    """XOR data with the repeating key, as if data started at file offset `offset`."""
    if not key or not any(key):
        return data
    k = len(key)
    rot = offset % k
    key = key[rot:] + key[:rot]
    reps = len(data) // k + 1
    stream = (key * reps)[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


def read_xor_key(blk_path: str) -> bytes:
    """Look for xor.dat next to the blk file. Returns b"" if there is none."""
    p = os.path.join(os.path.dirname(os.path.abspath(blk_path)), "xor.dat")
    if os.path.exists(p):
        with open(p, "rb") as f:
            key = f.read()
        if len(key) != 8:
            raise ValueError(f"xor.dat must be 8 bytes, got {len(key)}")
        return key
    return b""


def iter_blocks(data: bytes, key: bytes = b"") -> Iterator[Tuple[str, int, bytes]]:
    """Yield (network, file_offset, raw_block) for every record in a blk file.

    Stops at zero padding. Raises ValueError on an unknown magic or a record
    that runs past the end of the file.
    """
    plain = xor_bytes(data, key)
    pos = 0
    n = len(plain)
    while pos + 8 <= n:
        magic = plain[pos:pos + 4]
        if magic == b"\x00\x00\x00\x00":
            break  # preallocated tail
        net = _BY_MAGIC.get(magic)
        if net is None:
            raise ValueError(f"unknown magic {magic.hex()} at offset {pos} (wrong xor key?)")
        size = int.from_bytes(plain[pos + 4:pos + 8], "little")
        if pos + 8 + size > n:
            raise ValueError(f"record at offset {pos} claims {size} bytes, file is truncated")
        yield net, pos + 8, plain[pos + 8:pos + 8 + size]
        pos += 8 + size


def read_blk_file(path: str, key: Optional[bytes] = None):
    """Read a blk*.dat file; the key defaults to xor.dat in the same folder."""
    with open(path, "rb") as f:
        data = f.read()
    if key is None:
        key = read_xor_key(path)
    return list(iter_blocks(data, key))


def write_blk_file(path: str, blocks, key: bytes = b"", network: str = "main", pad: int = 0) -> None:
    """Write blocks in blk*.dat framing (used by tests and demos)."""
    magic = MAGIC[network]
    out = b"".join(magic + len(b).to_bytes(4, "little") + b for b in blocks) + b"\x00" * pad
    with open(path, "wb") as f:
        f.write(xor_bytes(out, key))
