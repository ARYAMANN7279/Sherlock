"""BIP352 send-and-receive test vectors, all of them.

Vectors: vectors/bip352-send-and-receive.json, from bitcoin/bips
bip-0352/send_and_receive_test_vectors.json at commit
f2e3928d6b67712c05f50b615e020e9f67cce71f (blob sha 1e0690ca, 31 cases).
The checks mirror the BIP's reference.py: input keys, private key sum,
shared secrets, output sets, addresses, tweak, found outputs, priv key
tweaks and BIP340 signatures.
"""

import json
import os

import pytest

from keyforge import schnorr
from keyforge.hashes import sha256
from keyforge.secp256k1 import N, Point, g_mul

from sherlock import silentpay as sp
from sherlock.parse import Reader

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "vectors", "bip352-send-and-receive.json")
with open(VECTORS) as f:
    CASES = json.load(f)

MSG = sha256(b"message")
AUX = sha256(b"random auxiliary data")


def witness_stack(h: str):
    if not h:
        return []
    r = Reader(bytes.fromhex(h))
    return [r.varbytes() for _ in range(r.varint())]


def outpoint(vin):
    return bytes.fromhex(vin["txid"])[::-1] + vin["vout"].to_bytes(4, "little")


def input_keys(vins):
    """(pubkey, vin) pairs for eligible inputs, in order."""
    out = []
    for v in vins:
        spk = bytes.fromhex(v["prevout"]["scriptPubKey"]["hex"])
        p = sp.pubkey_from_input(spk, bytes.fromhex(v["scriptSig"]), witness_stack(v["txinwitness"]))
        if p is not None:
            out.append((p, v, spk))
    return out


def test_vector_file_shape():
    assert len(CASES) == 31
    assert sum(len(c["sending"]) for c in CASES) == 31
    assert sum(len(c["receiving"]) for c in CASES) == 32


@pytest.mark.parametrize("case", CASES, ids=[c["comment"][:60] for c in CASES])
def test_sending(case):
    for t in case["sending"]:
        given, exp = t["given"], t["expected"]
        keys = input_keys(given["vin"])
        assert [p.sec().hex() for p, _, _ in keys] == exp["input_pub_keys"]
        recipients = []
        for r in given["recipients"]:
            _, _, B_scan, B_m = sp.decode_address(r["address"])
            assert B_scan.sec().hex() == r["scan_pub_key"]
            assert B_m.sec().hex() == r["spend_pub_key"]
            recipients += [r["address"]] * r.get("count", 1)
        if not keys:
            assert exp["outputs"] == [[]]
            continue
        priv = [(int(v["private_key"], 16), spk[:2] == b"\x51\x20") for _, v, spk in keys]
        outpoints = [outpoint(v) for v in given["vin"]]
        a = 0
        for d, tr in priv:
            if tr and not g_mul(d).has_even_y:
                d = N - d
            a = (a + d) % N
        if a == 0:
            with pytest.raises(sp.SilentPaymentError):
                sp.create_outputs(priv, outpoints, recipients)
            assert exp["outputs"] == [[]]
            continue
        assert f"{a:064x}" == exp["input_private_key_sum"]
        # shared secret per recipient
        ih = sp.input_hash(outpoints, g_mul(a))
        for i, r in enumerate(given["recipients"]):
            if i < len(exp.get("shared_secrets", [])) and exp["shared_secrets"][i] is not None:
                B_scan = Point.parse(bytes.fromhex(r["scan_pub_key"]))
                assert sp.shared_secret_sender(a, ih, B_scan).sec().hex() == exp["shared_secrets"][i]
        if len(recipients) > sp.K_MAX and len(set(recipients)) == 1:
            with pytest.raises(sp.SilentPaymentError):
                sp.create_outputs(priv, outpoints, recipients)
            assert exp["outputs"] == [[]]
            continue
        got = {x for _, x in sp.create_outputs(priv, outpoints, recipients)}
        assert any(got == set(s) for s in exp["outputs"]), "output set not among the expected sets"


@pytest.mark.parametrize("case", CASES, ids=[c["comment"][:60] for c in CASES])
def test_receiving(case):
    for t in case["receiving"]:
        given, exp = t["given"], t["expected"]
        b_scan = int(given["key_material"]["scan_priv_key"], 16)
        b_spend = int(given["key_material"]["spend_priv_key"], 16)
        B_spend = g_mul(b_spend)
        addrs = [sp.make_address(b_scan, B_spend)] + [sp.make_address(b_scan, B_spend, m) for m in given["labels"]]
        assert addrs == exp["addresses"]
        for a in addrs:  # decode round trip
            _, ver, B_scan, _ = sp.decode_address(a)
            assert ver == 0 and B_scan == g_mul(b_scan)
        keys = input_keys(given["vin"])
        found = []
        if keys:
            A = sp.sum_points([p for p, _, _ in keys])
            if A.is_infinity:
                assert exp["outputs"] == []
                continue
            assert A.sec().hex() == exp["input_pub_key_sum"]
            ih = sp.input_hash([outpoint(v) for v in given["vin"]], A)
            assert (A * ih).sec().hex() == exp["tweak"]
            assert (A * (ih * b_scan % N)).sec().hex() == exp["shared_secret"]
            outs = [bytes.fromhex(o) for o in given["outputs"]]
            found = sp.scan_outputs(b_scan, B_spend, A, ih, outs, sp.label_table(b_scan, given["labels"]))
        for o in found if "outputs" in exp else found[:3]:  # sign all, or a sample for the K_max case
            d = (b_spend + int(o["priv_key_tweak"], 16)) % N
            P = g_mul(d)
            assert P.xonly().hex() == o["pub_key"]
            if not P.has_even_y:
                d = N - d
            sig = schnorr.sign(d.to_bytes(32, "big"), MSG, AUX)
            assert schnorr.verify(bytes.fromhex(o["pub_key"]), MSG, sig)
            o["signature"] = sig.hex()
        if "outputs" in exp:
            want = {frozenset(d.items()) for d in exp["outputs"]}
            got = {frozenset({k: o[k] for k in ("pub_key", "priv_key_tweak", "signature")}.items()) for o in found}
            assert got == want
        else:
            assert len(found) == exp["n_outputs"]


def test_address_errors():
    good = CASES[0]["sending"][0]["given"]["recipients"][0]["address"]
    assert len(good) == 116
    with pytest.raises(sp.SilentPaymentError):
        sp.decode_address(good[:-1] + ("q" if good[-1] != "q" else "p"))  # checksum
    with pytest.raises(sp.SilentPaymentError):
        sp.decode_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")  # bech32, wrong hrp
    hrp, ver, B_scan, B_spend = sp.decode_address(good)
    t = sp.encode_address(B_scan, B_spend, hrp="tsp")
    assert t.startswith("tsp1q") and len(t) == 117
    assert sp.decode_address(t)[0] == "tsp"
    v1 = sp.encode_address(B_scan, B_spend, version=1)
    assert sp.decode_address(v1)[1] == 1
    # v31 is reserved
    from keyforge import bech32
    data = [31] + bech32.convertbits(B_scan.sec() + B_spend.sec(), 8, 5)
    with pytest.raises(sp.SilentPaymentError):
        sp.decode_address(bech32.encode("sp", data, bech32.BECH32M))
    # v0 with extra payload is rejected, v1 with extra payload is accepted
    data0 = [0] + bech32.convertbits(B_scan.sec() + B_spend.sec() + b"\x00" * 5, 8, 5)
    with pytest.raises(sp.SilentPaymentError):
        sp.decode_address(bech32.encode("sp", data0, bech32.BECH32M))
    data1 = [1] + bech32.convertbits(B_scan.sec() + B_spend.sec() + b"\x00" * 5, 8, 5)
    assert sp.decode_address(bech32.encode("sp", data1, bech32.BECH32M))[2] == B_scan
