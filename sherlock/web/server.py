"""Small JSON + static file server for the web report (standard library only).

Routes:
  GET /                         index.html (static page, no external CDNs)
  GET /app.js, /style.css       static assets
  GET /api/health               {"ok": true}
  GET /api/reports              loaded reports with their totals
  GET /api/report/<r>           totals, block summaries and clusters (no tx lists)
  GET /api/report/<r>/block/<b>/txs?q=&label=&offset=&limit=
                                compact, filtered tx rows for the table
  GET /api/report/<r>/tx/<txid> one tx with all inputs, outputs and findings

The server keeps reports in memory and sends the browser only the page of
rows it shows, so a 7,000-tx block stays fast.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


class ReportStore:
    def __init__(self, reports):
        self.reports = []  # (name, report, {txid: (block_index, tx)})
        for name, rep in reports:
            idx = {}
            for bi, b in enumerate(rep["blocks"]):
                for t in b["transactions"]:
                    idx[t["txid"]] = (bi, t)
            self.reports.append((name, rep, idx))

    def listing(self):
        return [{"id": i, "name": n, "totals": r["totals"], "generated": r["generated"]}
                for i, (n, r, _) in enumerate(self.reports)]

    def overview(self, ri):
        name, rep, _ = self.reports[ri]
        return {"name": name, "totals": rep["totals"], "clusters": rep["clusters"],
                "blocks": [b["summary"] for b in rep["blocks"]]}

    @staticmethod
    def row(t):
        return {"txid": t["txid"], "index": t["index"], "fee": t["fee"], "feerate": t["feerate"],
                "vsize": t["vsize"], "inputs": t["input_count"], "outputs": t["output_count"],
                "coinbase": t["coinbase"],
                "labels": sorted({f["label"] for f in t["findings"]})}

    def txs(self, ri, bi, q="", label="", offset=0, limit=50):
        txs = self.reports[ri][1]["blocks"][bi]["transactions"]
        q = q.strip().lower()
        out = []
        for t in txs:
            if label and not any(f["label"] == label or f["heuristic"] == label for f in t["findings"]):
                continue
            if q and not (t["txid"].startswith(q)
                          or any(q == (x.get("address") or "").lower() for x in t["inputs"] + t["outputs"])
                          or any(q in f["label"] for f in t["findings"])):
                continue
            out.append(t)
        return {"total": len(out), "offset": offset,
                "rows": [self.row(t) for t in out[offset:offset + limit]]}

    def tx(self, ri, txid):
        hit = self.reports[ri][2].get(txid)
        if not hit:
            return None
        bi, t = hit
        return dict(t, block=bi)


def make_handler(store: ReportStore):
    class Handler(BaseHTTPRequestHandler):
        server_version = "sherlock/1.0"

        def log_message(self, fmt, *args):  # keep the console quiet
            pass

        def _send(self, code, body: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj).encode())

        def _error(self, code, msg):
            self._json({"error": {"code": code, "message": msg}}, code)

        def do_GET(self):
            u = urlparse(self.path)
            parts = [p for p in u.path.split("/") if p]
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if not parts:
                    return self._static("index.html")
                if parts[0] != "api":
                    return self._static("/".join(parts))
                if parts[1:] == ["health"]:
                    return self._json({"ok": True, "reports": len(store.reports)})
                if parts[1:] == ["reports"]:
                    return self._json(store.listing())
                if len(parts) >= 3 and parts[1] == "report":
                    ri = int(parts[2])
                    if not 0 <= ri < len(store.reports):
                        return self._error(404, "no such report")
                    if len(parts) == 3:
                        return self._json(store.overview(ri))
                    if len(parts) == 6 and parts[3] == "block" and parts[5] == "txs":
                        return self._json(store.txs(ri, int(parts[4]), qs.get("q", ""), qs.get("label", ""),
                                                    int(qs.get("offset", 0)), min(int(qs.get("limit", 50)), 500)))
                    if len(parts) == 5 and parts[3] == "tx":
                        t = store.tx(ri, parts[4].lower())
                        return self._json(t) if t else self._error(404, "tx not in this report")
                return self._error(404, "unknown route")
            except (ValueError, IndexError) as e:
                return self._error(400, f"bad request: {e}")

        def _static(self, rel):
            path = os.path.normpath(os.path.join(STATIC, rel))
            if not path.startswith(STATIC) or not os.path.isfile(path):
                return self._error(404, "not found")
            with open(path, "rb") as f:
                body = f.read()
            self._send(200, body, TYPES.get(os.path.splitext(path)[1], "application/octet-stream"))

    return Handler


def make_server(reports, port=8352, host="127.0.0.1"):
    return ThreadingHTTPServer((host, port), make_handler(ReportStore(reports)))


def serve(reports, port=8352, host="127.0.0.1"):
    httpd = make_server(reports, port, host)
    print(f"sherlock web report on http://{host}:{httpd.server_address[1]}/  (Ctrl+C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
