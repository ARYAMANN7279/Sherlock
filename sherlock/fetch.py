"""Read-only fetcher for real mainnet data from the mempool.space REST API.

Everything is cached under data/ so the network is touched once:
  data/blocks/<height>.bin.gz      raw block bytes (from /api/block/<hash>/raw)
  data/prevouts/<height>.json.gz   prevout value + scriptPubKey for every input
  data/txs/<txid>.json             a single tx (raw hex) and its prevouts

Prevouts come from /api/block/<hash>/txs/<start> (25 txs per page, each input
carries its prevout). That is about 25 times fewer requests than calling
/api/tx/<txid> once per parent transaction. Requests are spaced out and
retried on HTTP 429 to stay gentle with the public API.
"""

import gzip
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request

API = "https://mempool.space/api"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(HERE, "data")
DELAY = 0.35  # seconds between requests
_UA = {"User-Agent": "sherlock-edu/1.0 (read-only, cached)"}


def _get(path: str, binary: bool = False, tries: int = 6):
    """GET with curl when available (urllib stalled on DNS in one test setup)."""
    if shutil.which("curl"):
        return _get_curl(API + path, binary, tries)
    return _get_urllib(API + path, binary, tries)


def _get_curl(url: str, binary: bool, tries: int):
    wait = 2.0
    for attempt in range(tries):
        p = subprocess.run(["curl", "-sS", "--max-time", "60", "-A", _UA["User-Agent"],
                            "-w", "\n%{http_code}", url], capture_output=True)
        body, _, code = p.stdout.rpartition(b"\n")
        if p.returncode == 0 and code == b"200":
            time.sleep(DELAY)
            return body if binary else body.decode()
        if attempt < tries - 1:
            time.sleep(wait)
            wait *= 2
            continue
        raise RuntimeError(f"GET {url} failed: curl rc={p.returncode} http={code.decode(errors='replace')}")
    raise RuntimeError("unreachable")


def _get_urllib(url: str, binary: bool, tries: int):
    wait = 2.0
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers=_UA)
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read()
            time.sleep(DELAY)
            return body if binary else body.decode()
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < tries - 1:
                time.sleep(wait)
                wait *= 2
                continue
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt < tries - 1:
                time.sleep(wait)
                wait *= 2
                continue
            raise
    raise RuntimeError("unreachable")


def block_hash(height: int) -> str:
    return _get(f"/block-height/{height}").strip()


def block_path(height: int) -> str:
    return os.path.join(DATA, "blocks", f"{height}.bin.gz")


def prevout_path(height: int) -> str:
    return os.path.join(DATA, "prevouts", f"{height}.json.gz")


def fetch_block(height: int, with_prevouts: bool = True, log=print) -> str:
    """Download block `height` (and its prevouts) into data/ unless cached."""
    os.makedirs(os.path.dirname(block_path(height)), exist_ok=True)
    os.makedirs(os.path.dirname(prevout_path(height)), exist_ok=True)
    bh = None
    if not os.path.exists(block_path(height)):
        bh = block_hash(height)
        raw = _get(f"/block/{bh}/raw", binary=True)
        with gzip.open(block_path(height), "wb") as f:
            f.write(raw)
        log(f"block {height} {bh}: {len(raw)} bytes")
    if with_prevouts and not os.path.exists(prevout_path(height)):
        bh = bh or block_hash(height)
        info = json.loads(_get(f"/block/{bh}"))
        n = info["tx_count"]
        # Resumable: pages are appended to a .partial file as they arrive.
        partial = prevout_path(height) + ".partial"
        prevouts, done = {}, set()
        if os.path.exists(partial):
            with open(partial) as f:
                for line in f:
                    rec = json.loads(line)
                    done.add(rec["start"])
                    prevouts.update(rec["prevouts"])
        with open(partial, "a") as pf:
            for start in range(0, n, 25):
                if start in done:
                    continue
                page = json.loads(_get(f"/block/{bh}/txs/{start}"))
                chunk = {}
                for tx in page:
                    ins = []
                    for vin in tx["vin"]:
                        p = vin.get("prevout")
                        ins.append(None if vin.get("is_coinbase") or p is None
                                   else [p["value"], p["scriptpubkey"]])
                    chunk[tx["txid"]] = ins
                prevouts.update(chunk)
                pf.write(json.dumps({"start": start, "prevouts": chunk}) + "\n")
                pf.flush()
                if start % 500 == 0:
                    log(f"  prevouts {height}: {start + len(page)}/{n}")
        if len(prevouts) != n:
            raise RuntimeError(f"got prevouts for {len(prevouts)} of {n} txs")
        doc = {
            "source": f"{API}/block/{bh}/txs/<start> (mempool.space esplora API)",
            "fetched": time.strftime("%Y-%m-%d"),
            "height": height,
            "block_hash": bh,
            "format": "txid -> list of [value_sats, scriptPubKey_hex] per input, null for coinbase",
            "prevouts": prevouts,
        }
        with gzip.open(prevout_path(height), "wt") as f:
            json.dump(doc, f, separators=(",", ":"))
        os.remove(partial)
        log(f"prevouts {height}: {len(prevouts)} txs")
    return block_path(height)


def fetch_tx(txid: str, note: str = "", log=print) -> str:
    """Cache one tx (raw hex) plus the prevouts of its inputs."""
    path = os.path.join(DATA, "txs", f"{txid}.json")
    if os.path.exists(path):
        return path
    os.makedirs(os.path.dirname(path), exist_ok=True)
    raw = _get(f"/tx/{txid}/hex").strip()
    info = json.loads(_get(f"/tx/{txid}"))
    doc = {
        "source": f"{API}/tx/{txid} and /tx/{txid}/hex (mempool.space)",
        "fetched": time.strftime("%Y-%m-%d"),
        "note": note,
        "txid": txid,
        "block_height": info.get("status", {}).get("block_height"),
        "hex": raw,
        "prevouts": [None if v.get("is_coinbase") else [v["prevout"]["value"], v["prevout"]["scriptpubkey"]]
                     for v in info["vin"]],
    }
    with open(path, "w") as f:
        json.dump(doc, f, indent=1)
    log(f"tx {txid} cached")
    return path


def load_block_bytes(height: int) -> bytes:
    with gzip.open(block_path(height), "rb") as f:
        return f.read()


def load_prevouts(height: int):
    """Return {txid: [[value, spk_hex] | None, ...]} or None if not cached."""
    p = prevout_path(height)
    if not os.path.exists(p):
        return None
    with gzip.open(p, "rt") as f:
        return json.load(f)["prevouts"]


def cached_heights():
    d = os.path.join(DATA, "blocks")
    if not os.path.isdir(d):
        return []
    return sorted(int(n.split(".")[0]) for n in os.listdir(d) if n.endswith(".bin.gz"))


if __name__ == "__main__":  # python3 -m sherlock.fetch 170 774518 ...
    import sys
    for arg in sys.argv[1:]:
        if len(arg) == 64:
            fetch_tx(arg)
        else:
            fetch_block(int(arg))
