"""Change detection.

Most payments have two outputs: the payment and the change that goes back to
the sender. Finding the change output tells us which output stays in the
sender's cluster. Each signal below votes for one or more outputs; the output
with the clearly highest score wins.

Signals (weight in brackets):
  script_reuse      [2.0] the output pays an address that is also an input.
  type_match        [1.0] all inputs share one script type and only some outputs
                          have it. Wallets make change of their own type.
  round_amount      [0.8] some outputs are round numbers (multiple of 0.0001 BTC
                          or more) and others are not; payments are usually typed
                          in by a person, change is whatever is left.
  unnecessary_input [0.7] (optimal change) exactly one output is smaller than the
                          smallest input; if it were the payment, the wallet would
                          not have needed every input.
  fresh_vs_reused   [0.5] outputs to addresses already seen before vote against
                          being change (change addresses are normally fresh).
  largest_output    [0.3] with two outputs where one is at least 10x the other,
                          the large one is usually the remaining balance.

Confidence = min(0.95, 0.3 + 0.25 * margin) where margin is the winner's score
minus the runner-up's. A margin below 0.5 gives no finding.

Skipped: coinbase, CoinJoin, self-transfers and txs with one spendable output.

Limits: wallets that randomize change type or amount (or use PayJoin) defeat
these signals, and exchange batch payouts have no single change. Treat the
result as a hint, not a fact.
"""

from ..model import Finding

ID = "change"
NAME = "Change detection"


def roundness(value: int) -> int:
    """Number of trailing decimal zeros in a sats value, capped at 8."""
    n = 0
    while value and value % 10 == 0 and n < 8:
        value //= 10
        n += 1
    return n


def is_round(value: int) -> bool:
    return value > 0 and roundness(value) >= 4  # multiple of 10,000 sats


def score_outputs(view, ctx):
    outs = view.spend_outputs()
    scores = {i: 0.0 for i, _, _, _ in outs}
    signals = {i: [] for i, _, _, _ in outs}

    def vote(i, w, name):
        scores[i] += w
        signals[i].append(name if w > 0 else "-" + name)

    in_ids = {a for a in view.in_ids if a is not None}
    n_in = len(view.tx.vin)

    # script reuse
    for i, _, _, a in outs:
        if a in in_ids:
            vote(i, 2.0, "script_reuse")

    # type match
    in_types = {view.base_in_type(j) for j in range(n_in)}
    if len(in_types) == 1:
        t = next(iter(in_types))
        same = [i for i, _, ot, _ in outs if ot == t]
        if 0 < len(same) < len(outs):
            for i in same:
                vote(i, 1.0, "type_match")

    # round amounts
    rounds = [i for i, v, _, _ in outs if is_round(v)]
    if 0 < len(rounds) < len(outs):
        for i, v, _, _ in outs:
            if not is_round(v):
                vote(i, 0.8, "round_amount")

    # unnecessary input (optimal change)
    if n_in >= 2 and all(v is not None for v in view.in_values):
        min_in = min(view.in_values)
        small = [i for i, v, _, _ in outs if v < min_in]
        if len(small) == 1:
            vote(small[0], 0.7, "unnecessary_input")

    # fresh vs reused addresses
    reused = [i for i, _, _, a in outs
              if a not in in_ids and (ctx.seen_outputs.get(a, 0) or ctx.seen_inputs.get(a, 0))]
    if 0 < len(reused) < len(outs):
        for i in reused:
            vote(i, -0.5, "fresh_vs_reused")

    # largest output
    if len(outs) == 2:
        (i1, v1, _, _), (i2, v2, _, _) = outs
        if v1 >= 10 * v2 and v2 > 0:
            vote(i1, 0.3, "largest_output")
        elif v2 >= 10 * v1 and v1 > 0:
            vote(i2, 0.3, "largest_output")
    return scores, signals


def run(view, ctx):
    if view.is_coinbase or view.tags & {"coinjoin", "self_transfer"}:
        return
    outs = view.spend_outputs()
    if len(outs) < 2:
        return
    scores, signals = score_outputs(view, ctx)
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    (best, s1), (_, s2) = ranked[0], ranked[1]
    margin = s1 - s2
    if s1 <= 0 or margin < 0.5:
        return
    conf = min(0.95, 0.3 + 0.25 * margin)
    view.add(Finding(ID, "change_output", conf,
                     f"Output {best} is most likely change ({', '.join(signals[best])}).",
                     {"vout": best, "score": round(s1, 2), "margin": round(margin, 2),
                      "signals": {str(i): s for i, s in signals.items() if s}}))
    view.tags.add(f"change:{best}")
