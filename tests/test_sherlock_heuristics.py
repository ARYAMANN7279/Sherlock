"""Unit tests for every heuristic on hand-made transactions."""

from sherlock.cluster import UnionFind, build_clusters
from sherlock.craft import craft_tx, craft_view, spk
from sherlock.heuristics import ALL, change, coinjoin, opreturn
from sherlock.model import Context, TxView


def run_all(view, ctx=None):
    ctx = ctx or Context(height=900_000)
    for h in ALL:
        h.run(view, ctx)
    return {f.label: f for f in view.findings}


def labels(view):
    return {f.label for f in view.findings}


# ---------- common-input ownership ----------

def test_cioh_links_inputs():
    v = craft_view([(50_000, spk("p2wpkh", 1)), (60_000, spk("p2wpkh", 2))],
                   [(80_000, spk("p2wpkh", 3)), (29_000, spk("p2wpkh", 4))])
    f = run_all(v)["common_input_ownership"]
    assert f.confidence == 0.9 and f.details["count"] == 2
    assert "cioh_link" in v.tags


def test_cioh_single_input_or_same_address_no_finding():
    v = craft_view([(50_000, spk("p2wpkh", 1))], [(49_000, spk("p2wpkh", 3))])
    assert "common_input_ownership" not in run_all(v)
    v = craft_view([(50_000, spk("p2wpkh", 1)), (50_000, spk("p2wpkh", 1))], [(99_000, spk("p2wpkh", 3))])
    assert "common_input_ownership" not in run_all(v)


def test_cioh_skips_coinjoin():
    ins = [(1_000_500 + i, spk("p2wpkh", 10 + i)) for i in range(5)]
    outs = [(1_000_000, spk("p2wpkh", 20 + i)) for i in range(5)]
    f = run_all(craft_view(ins, outs))
    assert "cioh_skipped_coinjoin" in f and "common_input_ownership" not in f


# ---------- coinjoin ----------

def test_whirlpool_pattern():
    ins = [(5_000_400, spk("p2wpkh", i)) for i in range(5)]
    outs = [(5_000_000, spk("p2wpkh", 100 + i)) for i in range(5)]
    pattern, conf, d = coinjoin.classify(craft_view(ins, outs))
    assert pattern == "whirlpool" and conf == 0.95 and d["pool"] == "0.05 BTC"


def test_joinmarket_pattern():
    ins = [(9_000_000 + 1000 * i, spk("p2wpkh", i)) for i in range(4)]
    outs = [(6_357_366, spk("p2wpkh", 50 + i)) for i in range(4)] + \
           [(2_000_000 + 7 * i, spk("p2wpkh", 80 + i)) for i in range(3)]
    pattern, conf, _ = coinjoin.classify(craft_view(ins, outs))
    assert pattern == "joinmarket" and conf == 0.75


def test_wasabi2_pattern():
    denoms = [5_000, 10_000, 20_000, 50_000, 100_000, 131_072, 200_000, 262_144, 1_000_000, 1_062_882]
    outs = [(denoms[i % len(denoms)], spk("p2tr", 200 + i)) for i in range(40)] + [(123_457, spk("p2tr", 999))]
    ins = [(500_000 + i, spk("p2tr", i)) for i in range(30)]
    pattern, conf, _ = coinjoin.classify(craft_view(ins, outs))
    assert pattern == "wasabi2"


def test_batch_with_equal_outputs_from_one_input_is_not_coinjoin():
    outs = [(100_000, spk("p2wpkh", 50 + i)) for i in range(6)] + [(5_000_000, spk("p2wpkh", 1))]
    v = craft_view([(6_000_000, spk("p2wpkh", 1))], outs)
    assert coinjoin.classify(v) is None
    assert "batch_payment" in run_all(v)


# ---------- change detection ----------

def test_change_type_match_and_round_amount():
    # p2wpkh wallet pays 0.01 BTC to a p2tr address; change is the odd p2wpkh amount
    v = craft_view([(3_456_789, spk("p2wpkh", 1))],
                   [(1_000_000, spk("p2tr", 2)), (2_455_000 - 211, spk("p2wpkh", 3))])
    f = run_all(v)["change_output"]
    assert f.details["vout"] == 1
    assert "type_match" in f.details["signals"]["1"] and "round_amount" in f.details["signals"]["1"]
    assert f.confidence >= 0.7


def test_change_script_reuse():
    a = spk("p2pkh", 7)
    v = craft_view([(5_000_000_000, a)], [(1_000_000_000, spk("p2pkh", 8)), (4_000_000_000, a)])
    f = run_all(v)["change_output"]
    assert f.details["vout"] == 1 and "script_reuse" in f.details["signals"]["1"]


def test_change_unnecessary_input():
    # inputs 0.5 and 0.6 BTC; outputs 1.05 and 0.04 BTC (non round). The small output
    # is below the smallest input, so it is the change (optimal change heuristic).
    v = craft_view([(50_000_000, spk("p2wpkh", 1)), (60_000_000, spk("p2wpkh", 2))],
                   [(105_123_456, spk("p2wpkh", 3)), (4_870_000 + 3, spk("p2wpkh", 4))])
    scores, signals = change.score_outputs(v, Context())
    assert "unnecessary_input" in signals[1]


def test_change_no_finding_when_ambiguous():
    v = craft_view([(3_000_000, spk("p2wpkh", 1))],
                   [(1_234_567, spk("p2wpkh", 2)), (1_765_000 - 333, spk("p2wpkh", 3))])
    assert "change_output" not in run_all(v)


def test_change_reused_output_votes_against():
    ctx = Context(height=1)
    ctx.seen_outputs[craft_view([(1, spk("p2wpkh", 1))], [(1, spk("p2wpkh", 2))]).out_ids[0]] = 1
    v = craft_view([(3_000_000, spk("p2wpkh", 1))],
                   [(1_234_567, spk("p2wpkh", 2)), (1_765_000 - 333, spk("p2wpkh", 3))])
    _, signals = change.score_outputs(v, ctx)
    assert "-fresh_vs_reused" in signals[0]


def test_roundness():
    assert change.roundness(1_000_000) == 6 and change.is_round(50_000) and not change.is_round(12_345)


# ---------- address reuse ----------

def test_address_reuse_across_txs_and_in_tx():
    ctx = Context(height=1)
    a, b = spk("p2wpkh", 1), spk("p2wpkh", 2)
    v1 = craft_view([(10_000, spk("p2wpkh", 9))], [(5_000, a), (4_000, b)], seed=1)
    run_all(v1, ctx)
    v2 = craft_view([(20_000, spk("p2wpkh", 8))], [(7_000, a), (12_000, spk("p2wpkh", 3))], seed=2)
    f = run_all(v2, ctx)
    assert f["reused_output"].details["count"] == 1
    v3 = craft_view([(7_000, a)], [(6_000, a)], seed=3)
    assert "reuse_in_tx" in run_all(v3, ctx)
    v4 = craft_view([(7_000, a)], [(6_000, spk("p2wpkh", 77))], seed=4)
    assert "reused_input" in run_all(v4, ctx)


# ---------- consolidation / batch ----------

def test_consolidation():
    ins = [(10_000 * (i + 1), spk("p2wpkh", i)) for i in range(6)]
    f = run_all(craft_view(ins, [(200_000, spk("p2wpkh", 99))]))
    assert f["consolidation"].confidence == 0.9 and f["consolidation"].details["inputs"] == 6


def test_batch_payment():
    outs = [(10_000 + 17 * i, spk("p2wpkh", 100 + i)) for i in range(25)]
    f = run_all(craft_view([(10_000_000, spk("p2wpkh", 1))], outs))
    assert f["batch_payment"].confidence == 0.8


# ---------- self transfer ----------

def test_self_transfer_certain_and_possible():
    a, b = spk("p2wpkh", 1), spk("p2wpkh", 2)
    f = run_all(craft_view([(10_000, a), (20_000, b)], [(29_000, a)]))
    assert f["self_transfer"].confidence == 0.95
    assert "change_output" not in f
    f = run_all(craft_view([(10_000, spk("p2tr", 1))], [(9_000, spk("p2tr", 2))]))
    assert f["possible_self_transfer"].confidence == 0.4
    f = run_all(craft_view([(10_000, spk("p2wpkh", 1))], [(9_000, spk("p2tr", 2))]))
    assert "possible_self_transfer" not in f


# ---------- peeling ----------

def test_peeling_chain_of_three():
    ctx = Context(height=1)
    big_spk = spk("p2wpkh", 1)
    t1 = craft_tx([(100_000_000, spk("p2wpkh", 0))], [(99_000_000, big_spk), (900_000, spk("p2wpkh", 50))], seed=1)
    v1 = TxView(t1, [(100_000_000, spk("p2wpkh", 0))])
    run_all(v1, ctx)
    t2 = craft_tx([(99_000_000, big_spk)], [(800_000, spk("p2wpkh", 51)), (98_100_000, spk("p2wpkh", 2))],
                  prev_txids=[(bytes.fromhex(t1.txid)[::-1], 0)])
    v2 = TxView(t2, [(99_000_000, big_spk)])
    run_all(v2, ctx)
    t3 = craft_tx([(98_100_000, spk("p2wpkh", 2))], [(97_000_000, spk("p2wpkh", 3)), (1_000_000, spk("p2wpkh", 52))],
                  prev_txids=[(bytes.fromhex(t2.txid)[::-1], 1)])
    v3 = TxView(t3, [(98_100_000, spk("p2wpkh", 2))])
    f3 = run_all(v3, ctx)
    assert "peel_step" in labels(v1)
    assert {f.label: f for f in v2.findings}["peel_chain"].details["chain_length"] == 2
    assert f3["peel_chain"].details["chain_length"] == 3 and f3["peel_chain"].confidence == 0.75


def test_peeling_wrong_output_breaks_chain():
    ctx = Context(height=1)
    t1 = craft_tx([(100_000_000, spk("p2wpkh", 0))], [(99_000_000, spk("p2wpkh", 1)), (900_000, spk("p2wpkh", 50))], seed=1)
    run_all(TxView(t1, [(100_000_000, spk("p2wpkh", 0))]), ctx)
    t2 = craft_tx([(900_000, spk("p2wpkh", 50))], [(800_000, spk("p2wpkh", 51)), (90_000, spk("p2wpkh", 2))],
                  prev_txids=[(bytes.fromhex(t1.txid)[::-1], 1)])  # spends the SMALL output
    v2 = TxView(t2, [(900_000, spk("p2wpkh", 50))])
    run_all(v2, ctx)
    assert "peel_step" in labels(v2) and "peel_chain" not in labels(v2)


# ---------- OP_RETURN and inscriptions ----------

def test_op_return_kinds():
    assert opreturn.classify_op_return(bytes.fromhex("6a0b68656c6c6f20776f726c64"))[0] == "text"
    assert opreturn.classify_op_return(bytes.fromhex("6a5d0614c0a2331441"))[0] == "runestone"
    assert opreturn.classify_op_return(b"\x6a\x14omni" + b"\x00" * 16)[0] == "omni"
    assert opreturn.classify_op_return(b"\x6a\x04\xff\xfe\x00\x01")[0] == "data"
    v = craft_view([(10_000, spk("p2wpkh", 1))], [(0, bytes.fromhex("6a0b68656c6c6f20776f726c64")), (9_000, spk("p2wpkh", 2))])
    f = run_all(v)["op_return"]
    assert f.details["protocol"] == "text" and f.details["text"] == "hello world"


def _inscription_witness(body: bytes, ctype: bytes):
    leaf = (b"\x20" + b"\x22" * 32 + b"\xac"            # <xonly key> OP_CHECKSIG
            + b"\x00\x63\x03ord"                        # OP_FALSE OP_IF "ord"
            + b"\x01\x01" + bytes([len(ctype)]) + ctype  # tag 1: content type
            + b"\x00" + bytes([len(body)]) + body       # OP_0 then the body
            + b"\x68")                                  # OP_ENDIF
    control = b"\xc0" + b"\x33" * 32
    return [b"\x01" * 64, leaf, control]


def test_inscription_envelope_and_brc20():
    w = _inscription_witness(b'{"p":"brc-20","op":"mint","tick":"ordi","amt":"1000"}', b"text/plain;charset=utf-8")
    v = craft_view([(10_000, spk("p2tr", 1))], [(546, spk("p2tr", 2))], witnesses=[w])
    assert v.in_types == ["p2tr-script"]
    f = run_all(v)["brc20"]
    env = f.details["envelopes"][0]
    assert env["content_type"] == "text/plain;charset=utf-8" and env["brc20"] == {"op": "mint", "tick": "ordi"}
    w = _inscription_witness(b"\x89PNG....", b"image/png")
    v = craft_view([(10_000, spk("p2tr", 1))], [(546, spk("p2tr", 2))], witnesses=[w])
    assert run_all(v)["inscription"].details["envelopes"][0]["content_type"] == "image/png"


def test_inscription_with_annex():
    w = _inscription_witness(b"hi", b"text/plain") + [b"\x50\x01"]
    v = craft_view([(10_000, spk("p2tr", 1))], [(546, spk("p2tr", 2))], witnesses=[w])
    assert "inscription" in run_all(v)


# ---------- fee rate / RBF ----------

def test_rbf_and_anti_fee_sniping():
    v = craft_view([(10_000, spk("p2wpkh", 1))], [(9_000, spk("p2wpkh", 2))], locktime=899_990)
    f = run_all(v, Context(height=900_000))
    assert "rbf_signaled" in f and "anti_fee_sniping" in f
    v = craft_view([(10_000, spk("p2wpkh", 1))], [(9_000, spk("p2wpkh", 2))], sequence=0xFFFFFFFF)
    f = run_all(v, Context(height=900_000))
    assert "rbf_signaled" not in f and "anti_fee_sniping" not in f


def test_fee_and_feerate():
    v = craft_view([(10_000, spk("p2wpkh", 1))], [(9_000, spk("p2wpkh", 2))])
    assert v.fee == 1_000 and abs(v.feerate - 1_000 / v.tx.vsize) < 1e-9
    assert v.tx.weight == 3 * v.tx.base_size + v.tx.total_size


def test_fee_outlier_block_pass():
    from sherlock.heuristics import feerate
    views = [craft_view([(10_000, spk("p2wpkh", i))], [(10_000 - 200, spk("p2wpkh", 100 + i))], seed=i) for i in range(9)]
    views.append(craft_view([(100_000, spk("p2wpkh", 50))], [(10_000, spk("p2wpkh", 51))], seed=50))
    feerate.finalize(views, Context())
    assert "fee_outlier" in labels(views[-1]) and "fee_outlier" not in labels(views[0])


# ---------- clustering ----------

def test_union_find():
    uf = UnionFind()
    uf.union("a", "b")
    uf.union("c", "d")
    uf.union("b", "d")
    uf.add("e")
    assert uf.find("a") == uf.find("c") and uf.find("e") == "e"
    assert sorted(len(g) for g in uf.groups()) == [1, 4]


def test_build_clusters_skips_coinjoin():
    ctx = Context(height=1)
    v1 = craft_view([(50_000, spk("p2wpkh", 1)), (60_000, spk("p2wpkh", 2))], [(109_000, spk("p2wpkh", 3))], seed=1)
    v2 = craft_view([(50_000, spk("p2wpkh", 2)), (60_000, spk("p2wpkh", 4))], [(109_000, spk("p2wpkh", 5))], seed=2)
    cj = craft_view([(1_000_300, spk("p2wpkh", 10 + i)) for i in range(5)],
                    [(1_000_000, spk("p2wpkh", 20 + i)) for i in range(5)], seed=3)
    for v in (v1, v2, cj):
        run_all(v, ctx)
    cl = build_clusters([v1, v2, cj])
    assert len(cl) == 1 and cl[0]["size"] == 3 and len(cl[0]["txids"]) == 2


# ---------- keyless outputs ----------

def test_p2a_anchor_has_no_owner():
    from sherlock.script import P2A_SCRIPT
    # a 1-sat Runes-style chain step: spend an anchor, make a new anchor plus OP_RETURN
    v = craft_view([(240, P2A_SCRIPT)], [(239, P2A_SCRIPT), (0, bytes.fromhex("6a5d0614c0a2331441"))])
    f = run_all(v)
    assert v.in_ids == [None] and v.out_ids == [None, None]
    assert not ({"self_transfer", "possible_self_transfer", "reuse_in_tx", "reused_output"} & set(f))
    assert f["op_return"].details["protocol"] == "runestone"
    # an anchor next to a payment is not a change candidate
    v = craft_view([(50_000, spk("p2wpkh", 1))], [(240, P2A_SCRIPT), (49_000, spk("p2wpkh", 2))])
    assert [i for i, _, _, _ in v.spend_outputs()] == [1]


def test_postage_outputs_are_not_coinjoin():
    ins = [(10_000 + i, spk("p2tr", i)) for i in range(4)]
    outs = [(330, spk("p2tr", 50 + i)) for i in range(3)] + [(30_000, spk("p2tr", 60))]
    assert coinjoin.classify(craft_view(ins, outs)) is None
