"""Parser and blk*.dat tests."""

import json
import os

import pytest

from sherlock import blkfile, fetch
from sherlock.analyze import load_source
from sherlock.parse import (ParseError, Reader, block_subsidy, merkle_root, parse_block, parse_tx, parse_tx_hex,
                            ser_varint)

DATA = fetch.DATA
WHIRLPOOL = "ed3131b544fbf00a71709942e483b55e629312ecb181e6e819409f419ee0d226"
JOINMARKET = "0cb4870cf2dfa3877851088c673d163ae3c20ebcd6505c0be964d8fbcc856bbf"


def load_txfile(txid):
    with open(os.path.join(DATA, "txs", f"{txid}.json")) as f:
        return json.load(f)


@pytest.mark.parametrize("n", [0, 1, 0xFC, 0xFD, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000])
def test_varint_roundtrip(n):
    assert Reader(ser_varint(n)).varint() == n


@pytest.mark.parametrize("raw", ["fdfc00", "fe ffff0000".replace(" ", ""), "ff ffffffff00000000".replace(" ", "")])
def test_varint_non_canonical(raw):
    with pytest.raises(ParseError):
        Reader(bytes.fromhex(raw)).varint()


def test_block_170_first_payment():
    b = parse_block(fetch.load_block_bytes(170))
    assert b.header.hash == "00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee"
    assert [t.txid for t in b.txs][1] == "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
    assert b.computed_merkle_root() == b.header.merkle_root
    assert b.header.pow_ok() and b.size == 490 and b.weight == 1960
    assert b.witness_commitment_ok() is None  # no segwit txs in 2009
    assert sum(o.value for o in b.txs[1].vout) == 50 * 10**8


def test_segwit_tx_ids_sizes_and_roundtrip():
    d = load_txfile(WHIRLPOOL)
    tx = parse_tx_hex(d["hex"])
    assert tx.txid == WHIRLPOOL and tx.segwit and tx.wtxid != tx.txid
    assert tx.serialize().hex() == d["hex"]
    assert tx.weight == 3 * tx.base_size + tx.total_size
    assert tx.total_size == len(d["hex"]) // 2
    legacy = parse_tx_hex(tx.serialize(with_witness=False).hex())
    assert legacy.txid == tx.txid and not legacy.segwit


def test_tx_errors():
    h = load_txfile(JOINMARKET)["hex"]
    with pytest.raises(ParseError):
        parse_tx_hex(h[:-10])
    with pytest.raises(ParseError):
        parse_tx_hex(h + "00")
    with pytest.raises(ParseError):
        parse_tx(Reader(bytes.fromhex("0200000000")))  # segwit marker with flag 0 then nothing


def test_merkle_root_odd_count():
    a, b, c = (bytes([i]) * 32 for i in (1, 2, 3))
    assert merkle_root([a, b, c]) == merkle_root([a, b, c, c])
    assert merkle_root([a]) == a


def test_subsidy():
    assert block_subsidy(0) == 50 * 10**8
    assert block_subsidy(840_000) == 312_500_000
    assert block_subsidy(981_000) == 312_500_000
    assert block_subsidy(1_050_000) == 156_250_000
    assert block_subsidy(64 * 210_000) == 0


def test_bad_block():
    raw = fetch.load_block_bytes(170)
    with pytest.raises(ParseError):
        parse_block(raw[:-1])
    with pytest.raises(ParseError):
        parse_block(raw + b"\x00")


# ---------- blk*.dat ----------

def test_xor_bytes_offset():
    key = bytes(range(1, 9))
    data = bytes(range(40))
    full = blkfile.xor_bytes(data, key)
    assert blkfile.xor_bytes(data[13:], key, offset=13) == full[13:]
    assert blkfile.xor_bytes(full, key) == data
    assert blkfile.xor_bytes(data, b"\x00" * 8) == data


@pytest.mark.parametrize("key", [b"", b"\x00" * 8, bytes.fromhex("a1b2c3d4e5f60718")])
def test_blk_file_roundtrip(tmp_path, key):
    blocks = [fetch.load_block_bytes(170), fetch.load_block_bytes(774518)]
    path = tmp_path / "blk00000.dat"
    blkfile.write_blk_file(str(path), blocks, key=key, pad=4096)
    if key:
        (tmp_path / "xor.dat").write_bytes(key)
    recs = blkfile.read_blk_file(str(path))
    assert [r[2] for r in recs] == blocks and all(r[0] == "main" for r in recs)
    items = load_source(str(path))  # the CLI path: detects blk*.dat and xor.dat
    assert len(items) == 2 and parse_block(items[1][0]).header.hash.startswith("00000000000000000001690e")


def test_blk_wrong_key_and_truncation(tmp_path):
    path = tmp_path / "blk00001.dat"
    blkfile.write_blk_file(str(path), [fetch.load_block_bytes(170)], key=bytes.fromhex("0102030405060708"))
    with pytest.raises(ValueError, match="magic"):
        blkfile.read_blk_file(str(path), key=b"")
    data = path.read_bytes()
    path.write_bytes(data[:-5])
    with pytest.raises(ValueError, match="truncated"):
        blkfile.read_blk_file(str(path), key=bytes.fromhex("0102030405060708"))


def test_testnet_magic(tmp_path):
    path = tmp_path / "blk00002.dat"
    blkfile.write_blk_file(str(path), [fetch.load_block_bytes(170)], network="signet")
    assert blkfile.read_blk_file(str(path))[0][0] == "signet"
