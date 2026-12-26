"""OP_RETURN data and inscription (ordinals envelope) detection.

OP_RETURN outputs carry data and are provably unspendable. They are sorted by
what the data looks like:
  witness_commitment  coinbase output 6a24aa21a9ed... (BIP141)
  runestone           OP_RETURN OP_13 ... (Runes protocol)
  omni                data starts with "omni" (Omni Layer, e.g. old USDT)
  text                data is printable UTF-8
  data                anything else

Inscriptions (ordinals) hide data in a taproot script-path witness, inside an
"envelope" that never executes:
    OP_FALSE OP_IF "ord" <tag> <value> ... OP_0 <body chunks> OP_ENDIF
Tag 1 is the content type. A JSON body with "p": "brc-20" is a BRC-20 token
operation. The envelope is found by scanning the tapscript (the witness item
before the control block, after removing an annex).

These are facts about the tx (confidence 1.0), and also a privacy signal: a
wallet that makes inscriptions is easy to fingerprint.
"""

import json

from ..model import Finding
from .. import script as S

ID = "opreturn"
NAME = "OP_RETURN and inscriptions"
ENVELOPE = b"\x00\x63\x03ord"


def classify_op_return(spk: bytes):
    """Return (kind, data_bytes)."""
    if spk[:6] == bytes.fromhex("6a24aa21a9ed"):
        return "witness_commitment", spk[6:38]
    if len(spk) >= 2 and spk[1] == 0x5D:
        return "runestone", spk[2:]
    data = b""
    try:
        for op, d in S.iter_ops(spk[1:]):
            if d is not None:
                data += d
    except ValueError:
        data = spk[1:]
    if data[:4] == b"omni":
        return "omni", data
    if data:
        try:
            txt = data.decode("utf-8")
            if txt.isprintable():
                return "text", data
        except UnicodeDecodeError:
            pass
    return "data", data


def tapscript(witness):
    """The leaf script of a taproot script-path spend, or None."""
    stack, _ = S.taproot_annex_split(witness)
    if len(stack) < 2:
        return None
    cb = stack[-1]
    if len(cb) < 33 or (len(cb) - 33) % 32 or (cb[0] & 0xFE) != 0xC0:
        return None
    return stack[-2]


def parse_envelopes(script: bytes):
    """Return a list of {content_type, body_size, brc20} for each ord envelope."""
    found = []
    start = 0
    while True:
        pos = script.find(ENVELOPE, start)
        if pos < 0:
            return found
        start = pos + len(ENVELOPE)
        fields, body, in_body = {}, b"", False
        try:
            ops = S.iter_ops(script[start:])
            pending_tag = None
            for op, data in ops:
                if op == S.OP_ENDIF:
                    break
                if data is None:
                    if op == S.OP_0:
                        data = b""
                    elif S.OP_1 <= op <= S.OP_16:
                        data = bytes([op - 0x50])
                    else:
                        break  # not a valid envelope body
                if in_body:
                    body += data
                elif pending_tag is None:
                    if data == b"":
                        in_body = True
                    else:
                        pending_tag = data
                else:
                    fields.setdefault(pending_tag, data)
                    pending_tag = None
        except ValueError:
            pass
        ctype = fields.get(b"\x01", b"").decode("utf-8", "replace") or None
        brc20 = None
        if body[:1] == b"{" and len(body) < 4096:
            try:
                j = json.loads(body)
                if isinstance(j, dict) and str(j.get("p", "")).lower() == "brc-20":
                    brc20 = {"op": j.get("op"), "tick": j.get("tick")}
            except (ValueError, UnicodeDecodeError):
                pass
        found.append({"content_type": ctype, "body_size": len(body), "brc20": brc20})


def run(view, ctx):
    for i, (o, t) in enumerate(zip(view.tx.vout, view.out_types)):
        if t != "op_return":
            continue
        kind, data = classify_op_return(o.script_pubkey)
        if kind == "witness_commitment":
            continue  # normal for every segwit block, not interesting per tx
        d = {"vout": i, "protocol": kind, "size": len(data)}
        if kind == "text":
            d["text"] = data.decode("utf-8")[:80]
        view.add(Finding(ID, "op_return", 1.0, f"Output {i} carries {len(data)} bytes of {kind} data.", d))
        view.tags.add(f"op_return:{kind}")
    envs = []
    for j, txin in enumerate(view.tx.vin):
        if not txin.witness:
            continue
        ts = tapscript(txin.witness)
        if ts and ENVELOPE in ts:
            for e in parse_envelopes(ts):
                e["vin"] = j
                envs.append(e)
    if envs:
        types = sorted({e["content_type"] or "unknown" for e in envs})
        brc = [e for e in envs if e["brc20"]]
        label = "brc20" if brc else "inscription"
        view.add(Finding(ID, label, 1.0,
                         f"{len(envs)} ordinals inscription envelope(s) found ({', '.join(types)}).",
                         {"count": len(envs), "envelopes": envs[:10]}))
        view.tags.add("inscription")
