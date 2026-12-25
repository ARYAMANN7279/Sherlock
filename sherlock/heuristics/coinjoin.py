"""CoinJoin detection.

A CoinJoin merges inputs from several owners into one transaction with many
outputs of the same value, so nobody can tell which equal output belongs to
which input. That breaks common-input-ownership, so this module runs first
and tags the tx; the cluster builder and the change detector then skip it.

Patterns checked, strongest first:
  whirlpool   n inputs == n outputs (5 normally, up to 8), every output the
              same pool value (0.001 / 0.01 / 0.05 / 0.5 BTC), all one script type.
  wasabi2     WabiSabi rounds: many inputs and outputs (>= 20 each), most output
              values from Wasabi's standard denomination set, with repeats.
  wasabi1     >= 10 equal outputs close to 0.1 BTC, plus mixed change.
  joinmarket  one group of c >= 3 equal outputs, at least c inputs, at most
              c + c + 1 outputs (each peer may get one change output), the equal
              value is usually not a round number.
  generic     any other tx with >= 2 equal outputs, >= 2 inputs from more than
              one address and at least as many inputs as equal outputs.
The last three need an equal value of at least 5,000 sats, so ordinals and
runes postage outputs (330 or 546 sats) do not count as mixing.

Limits: a single user can fake any of these shapes, and PayJoin or batched
equal payouts can look similar. Confidence is lower for the generic case.
"""

from collections import Counter

from ..model import Finding

ID = "coinjoin"
NAME = "CoinJoin detection"

# Equal outputs below this are postage (330 / 546 sat ordinals and runes
# outputs), not mixing amounts. Wasabi's smallest denomination is 5,000 sats.
MIN_EQUAL_VALUE = 5_000

WHIRLPOOL_POOLS = {100_000: "0.001 BTC", 1_000_000: "0.01 BTC", 5_000_000: "0.05 BTC", 50_000_000: "0.5 BTC"}


def _wasabi2_denoms():
    d = set()
    lo, hi = 5_000, 137_438_953_472  # WabiSabi standard denominations range
    v = 1
    while v <= hi:
        if v >= lo:
            d.add(v)
        v *= 2
    v = 1
    while v <= hi:
        for m in (1, 2):
            if lo <= v * m <= hi:
                d.add(v * m)
        v *= 3
    v = 1
    while v <= hi:
        for m in (1, 2, 5):
            if lo <= v * m <= hi:
                d.add(v * m)
        v *= 10
    return d


WASABI2_DENOMS = _wasabi2_denoms()


def classify(view):
    """Return (pattern, confidence, details) or None."""
    if view.is_coinbase:
        return None
    outs = view.spend_outputs()
    n_in, n_out = len(view.tx.vin), len(outs)
    if n_in < 2 or n_out < 2:
        return None
    values = [v for _, v, _, _ in outs]
    counts = Counter(values)
    eq_value, eq_count = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
    distinct_in = len({a for a in view.in_ids if a is not None}) or n_in
    details = {"equal_value": eq_value, "equal_count": eq_count, "inputs": n_in, "outputs": n_out}

    # Whirlpool
    if (eq_count == n_out and n_in == n_out and 5 <= n_out <= 8 and eq_value in WHIRLPOOL_POOLS
            and len(set(view.out_types)) == 1):
        details["pool"] = WHIRLPOOL_POOLS[eq_value]
        return "whirlpool", (0.95 if n_out == 5 else 0.85), details

    # Wasabi 2 (WabiSabi)
    if n_in >= 20 and n_out >= 20:
        in_denoms = sum(1 for v in values if v in WASABI2_DENOMS)
        repeated = sum(c for v, c in counts.items() if c >= 2 and v in WASABI2_DENOMS)
        if in_denoms / n_out >= 0.5 and repeated >= 10:
            details["standard_denomination_outputs"] = in_denoms
            return "wasabi2", 0.85, details

    if eq_count < 2 or distinct_in < 2 or n_in < eq_count or eq_value < MIN_EQUAL_VALUE:
        return None

    # Wasabi 1.x
    if eq_count >= 10 and 8_000_000 <= eq_value <= 12_000_000:
        return "wasabi1", 0.8, details

    # JoinMarket
    if eq_count >= 3 and eq_count <= n_out <= 2 * eq_count + 1:
        conf = 0.75 if eq_value % 10_000 else 0.6
        return "joinmarket", conf, details

    # Generic equal-output join
    if eq_count >= 2 and eq_count * 2 >= n_out - 1:
        conf = 0.5 if eq_count >= 3 else 0.35
        return "equal_output", conf, details
    return None


def run(view, ctx):
    r = classify(view)
    if not r:
        return
    pattern, conf, details = r
    details["pattern"] = pattern
    view.add(Finding(ID, "coinjoin", conf,
                     f"{details['equal_count']} outputs of {details['equal_value']} sats with "
                     f"{details['inputs']} inputs match the {pattern} CoinJoin pattern.", details))
    if conf >= 0.5:
        view.tags.add("coinjoin")
