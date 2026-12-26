"""Address clusters from common-input-ownership, with union-find.

Every tx with a CIOH finding (not a CoinJoin) links all its input addresses.
Union-find (disjoint set) keeps one representative per cluster; with path
halving and union by size each operation is close to O(1), so a block of
10,000 inputs clusters in milliseconds.

Optionally (link_change=True) a confident change output joins the input
cluster too. That grows clusters but also spreads change-detection mistakes,
so it is off by default.
"""

from collections import defaultdict


class UnionFind:
    def __init__(self):
        self.parent = {}
        self.size = {}

    def add(self, x):
        if x not in self.parent:
            self.parent[x] = x
            self.size[x] = 1

    def find(self, x):
        self.add(x)
        p = self.parent
        while p[x] != x:
            p[x] = p[p[x]]  # path halving
            x = p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return ra
        if self.size[ra] < self.size[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        self.size[ra] += self.size[rb]
        return ra

    def groups(self):
        g = defaultdict(list)
        for x in self.parent:
            g[self.find(x)].append(x)
        return list(g.values())


def build_clusters(views, link_change: bool = False, change_min_conf: float = 0.7):
    uf = UnionFind()
    links = defaultdict(set)  # address -> txids that linked it
    for v in views:
        if "cioh_link" not in v.tags:
            continue
        ids = sorted({a for a in v.in_ids if a is not None})
        for a in ids:
            links[a].add(v.txid)
        for a in ids[1:]:
            uf.union(ids[0], a)
        if link_change:
            for f in v.findings:
                if f.label == "change_output" and f.confidence >= change_min_conf:
                    c = v.out_ids[f.details["vout"]]
                    if c:
                        uf.union(ids[0], c)
                        links[c].add(v.txid)
    clusters = []
    for members in uf.groups():
        if len(members) < 2:
            continue
        txids = set()
        for a in members:
            txids |= links[a]
        clusters.append({"size": len(members), "addresses": sorted(members), "txids": sorted(txids)})
    clusters.sort(key=lambda c: (-c["size"], c["addresses"][0]))
    for i, c in enumerate(clusters):
        c["id"] = i
    return clusters


def cluster_graph(cluster, views_by_txid, max_nodes: int = 60):
    """Nodes (addresses) and edges (address pair, txid) for drawing one cluster.

    Each linking tx contributes a star: its first input address to every other
    input address of that tx. That is enough to show why addresses are joined.
    """
    members = set(cluster["addresses"])
    nodes, edges = set(), []
    for txid in cluster["txids"]:
        v = views_by_txid.get(txid)
        if v is None:
            continue
        ids = sorted({a for a in v.in_ids if a in members})
        for a in ids[1:]:
            if len(nodes) >= max_nodes and (a not in nodes or ids[0] not in nodes):
                continue
            nodes.update((ids[0], a))
            edges.append({"a": ids[0], "b": a, "txid": txid})
    return {"nodes": sorted(nodes), "edges": edges, "truncated": len(nodes) < len(members)}
