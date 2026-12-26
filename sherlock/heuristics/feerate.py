"""Fee rate, RBF signaling and locktime fingerprints.

Per transaction:
  rbf_signaled       some input has nSequence < 0xfffffffe (BIP125 opt-in).
  anti_fee_sniping   nLockTime is set to a recent height (within 100 blocks
                     below the block height). Bitcoin Core, Sparrow and others
                     do this, so it is a wallet fingerprint.
  fee_outlier        (block pass) fee rate at least 10x the block median and
                     above 50 sat/vB, or below a tenth of the median. (Not a
                     fixed 1 sat/vB floor: bitcoin/bitcoin#33106, merged Aug 2025,
                     lowered the default min relay fee, and many recent blocks
                     have a median below 1 sat/vB.)
These are facts (confidence 1.0), except fee_outlier (0.8, depends on the
block). The block summary also gets fee-rate percentiles from this data.

Limits: since full RBF became the default (Core 28) a tx can be replaced even
without the signal, so the flag shows wallet behavior, not replaceability.
"""

from ..model import Finding

ID = "feerate"
NAME = "Fee rate and RBF"


def run(view, ctx):
    if view.is_coinbase:
        return
    tx = view.tx
    if tx.signals_rbf():
        view.add(Finding(ID, "rbf_signaled", 1.0, "The tx opts in to replace-by-fee (BIP125).",
                         {"sequences": sorted({f"{i.sequence:08x}" for i in tx.vin})[:5]}))
        view.tags.add("rbf")
    h = ctx.height
    if h is not None and 0 < tx.locktime < 500_000_000 and h - 100 <= tx.locktime <= h:
        view.add(Finding(ID, "anti_fee_sniping", 1.0,
                         f"nLockTime {tx.locktime} is just below the block height {h}: anti fee sniping, "
                         "a known wallet fingerprint.", {"locktime": tx.locktime, "height": h}))


def percentile(sorted_vals, p):
    """Nearest-rank percentile on a sorted list."""
    if not sorted_vals:
        return None
    k = max(0, min(len(sorted_vals) - 1, int(round(p / 100 * (len(sorted_vals) - 1)))))
    return sorted_vals[k]


def finalize(views, ctx):
    rates = sorted(v.feerate for v in views if v.feerate is not None)
    if not rates:
        return
    med = percentile(rates, 50)
    for v in views:
        r = v.feerate
        if r is None:
            continue
        if (r >= 10 * med and r > 50) or (med > 0 and r < med / 10):
            v.add(Finding(ID, "fee_outlier", 0.8,
                          f"Fee rate {r:.1f} sat/vB is far from the block median {med:.1f} sat/vB.",
                          {"feerate": round(r, 2), "median": round(med, 2)}))
