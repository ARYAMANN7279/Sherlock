"""CLI commands, the web server, and a silent payment end-to-end run."""

import json
import os
import subprocess
import sys
import threading
import urllib.request

from keyforge.address import p2wpkh_script
from keyforge.secp256k1 import g_mul

from sherlock import silentpay as sp
from sherlock.analyze import analyze_sources
from sherlock.craft import craft_tx
from sherlock.model import TxView
from sherlock.web.server import make_server

CLI = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cli.py")

# BIP352 test vector keys ("Simple send: two inputs"), never real funds
IN_KEY_1 = int("eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1", 16)
IN_KEY_2 = int("93f5ed907ad5b2bdbbdcb5d9116ebc0a4e1f92f910d5260237fa45a9408aad16", 16)
SCAN = "0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c"
SPEND = "9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3"
ADDR = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv"


def run_cli(*args):
    p = subprocess.run([sys.executable, CLI, *args], capture_output=True, text=True, timeout=300)
    return p.returncode, json.loads(p.stdout) if p.stdout.strip() else None


def test_cli_analyze_json_and_md(tmp_path):
    out, md = tmp_path / "r.json", tmp_path / "r.md"
    rc, res = run_cli("analyze", "170", "--json", str(out), "--md", str(md))
    assert rc == 0 and res["blocks"][0]["merkle_root_ok"] is True
    rep = json.loads(out.read_text())
    assert rep["blocks"][0]["summary"]["tx_count"] == 2
    t = rep["blocks"][0]["transactions"][1]
    assert t["txid"].startswith("f4184fc5") and any(f["label"] == "change_output" for f in t["findings"])
    assert "# Sherlock chain-analysis report" in md.read_text()


def test_cli_analyze_hex_file(tmp_path):
    from sherlock import fetch
    p = tmp_path / "block170.hex"
    p.write_text(fetch.load_block_bytes(170).hex())
    rc, res = run_cli("analyze", str(p))
    assert rc == 0 and res["blocks"][0]["tx_count"] == 2


def test_cli_errors_are_json(tmp_path):
    rc, res = run_cli("analyze", str(tmp_path / "missing.hex"))
    assert rc == 1 and res["error"]["code"] == "not_found"
    bad = tmp_path / "bad.hex"
    bad.write_text("00ff")
    rc, res = run_cli("analyze", str(bad))
    assert rc == 1 and res["error"]["code"] == "invalid_input"
    rc, res = run_cli("sp-send", "--input", "00" * 32 + ":0:01", "--recipient", "sp1notanaddress")
    assert rc == 1 and res["error"]["code"] == "silent_payment"


def test_cli_sp_address_send_scan(tmp_path):
    rc, res = run_cli("sp-address", "--scan-key", SCAN, "--spend-key", SPEND, "--label", "1")
    assert rc == 0 and res["address"] == ADDR and res["labeled"]["1"].startswith("sp1q")
    txid1 = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
    txid2 = "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
    rc, res = run_cli("sp-send", "--input", f"{txid1}:0:{IN_KEY_1:064x}", "--input", f"{txid2}:0:{IN_KEY_2:064x}",
                      "--recipient", ADDR)
    # expected output of BIP352 vector "Simple send: two inputs"
    assert rc == 0 and res["outputs"][0]["xonly_output_key"] == \
        "3e9fce73d4e77a4809908e3c3a2e54ee147b9312dc5044a193d1fc85de46e3c1"


def _sp_tx():
    """A p2wpkh-funded tx paying ADDR plus a change label, signed by nobody (shape only)."""
    pub1, pub2 = g_mul(IN_KEY_1).sec(), g_mul(IN_KEY_2).sec()
    prev = [(bytes.fromhex("11" * 32), 3), (bytes.fromhex("22" * 32), 0)]
    outpoints = [t + v.to_bytes(4, "little") for t, v in prev]
    b_scan = int(SCAN, 16)
    change_addr = sp.make_address(b_scan, g_mul(int(SPEND, 16)), 0)
    outs = sp.create_outputs([(IN_KEY_1, False), (IN_KEY_2, False)], outpoints, [ADDR, change_addr, ADDR])
    ins = [(60_000, p2wpkh_script(pub1)), (40_000, p2wpkh_script(pub2))]
    vout = [(30_000, bytes.fromhex("5120" + x)) for _, x in outs] + [(9_000, p2wpkh_script(pub1))]
    tx = craft_tx(ins, vout, witnesses=[[b"\x30" * 71, pub1], [b"\x30" * 71, pub2]], prev_txids=prev)
    return TxView(tx, ins), outs


def test_silent_payment_end_to_end_on_a_crafted_tx(tmp_path):
    view, outs = _sp_tx()
    d = sp.tx_tweak_data(view)
    assert d is not None and d["eligible_inputs"] == 2
    found = sp.scan_tx(view, int(SCAN, 16), g_mul(int(SPEND, 16)), [0])
    assert len(found) == 3
    assert {f["pub_key"] for f in found} == {x for _, x in outs}
    assert sorted(str(f["label"]) for f in found) == ["0", "None", "None"]
    # same through the CLI, using the data/txs file format
    f = tmp_path / "sp_tx.json"
    f.write_text(json.dumps({"hex": view.tx.serialize().hex(),
                             "prevouts": [[v, s.hex()] for v, s in view.prevouts]}))
    rc, res = run_cli("sp-scan", "--scan-key", SCAN, "--spend-key", SPEND, "--tx", str(f))
    assert rc == 0 and res["eligible_txs"] == 1 and len(res["found"]) == 3


def test_silent_payment_ignores_tx_spending_witness_v2():
    view, _ = _sp_tx()
    ins = list(view.prevouts)
    ins[1] = (40_000, bytes.fromhex("5220" + "33" * 32))  # witness v2 prevout
    v2 = TxView(view.tx, ins)
    assert sp.tx_tweak_data(v2) is None


def _get(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10) as r:
        body = r.read()
        return r.status, r.headers.get("Content-Type"), body


def test_web_server_routes():
    rep = analyze_sources(["170", "774518"])
    httpd = make_server([("test", rep)], port=0)
    port = httpd.server_address[1]
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        st, ct, body = _get(port, "/api/health")
        assert st == 200 and json.loads(body)["ok"] is True
        st, ct, body = _get(port, "/")
        assert st == 200 and ct.startswith("text/html") and b"Sherlock" in body
        assert b"http" not in body.lower()  # no external CDNs or remote assets
        st, ct, body = _get(port, "/app.js")
        assert st == 200 and b"loadReports" in body
        ov = json.loads(_get(port, "/api/report/0")[2])
        assert [b["height"] for b in ov["blocks"]] == [170, 774518] and ov["clusters"]
        rows = json.loads(_get(port, "/api/report/0/block/1/txs?q=coinjoin&limit=10")[2])
        assert rows["total"] >= 4
        rows = json.loads(_get(port, "/api/report/0/block/1/txs?label=whirlpool")[2])
        assert rows["total"] == 0  # label filter is exact on finding label or heuristic id
        rows = json.loads(_get(port, "/api/report/0/block/1/txs?label=coinjoin")[2])
        assert any(r["txid"].startswith("ed3131b5") for r in rows["rows"])
        tx = json.loads(_get(port, "/api/report/0/tx/ed3131b544fbf00a71709942e483b55e629312ecb181e6e819409f419ee0d226")[2])
        assert tx["input_count"] == 5 and tx["block"] == 1
        try:
            _get(port, "/api/report/0/tx/" + "00" * 32)
            raise AssertionError("expected 404")
        except urllib.error.HTTPError as e:
            assert e.code == 404 and json.loads(e.read())["error"]["code"] == 404
        try:
            _get(port, "/../cli.py")
            raise AssertionError("expected 404")
        except urllib.error.HTTPError as e:
            assert e.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()
