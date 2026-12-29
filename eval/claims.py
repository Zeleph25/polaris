#!/usr/bin/env python3
"""Checks the paper's claims against the runs under results directories.

    eval/claims.py eval/results/crossover [eval/results/scale ...]
        [--polaris target/release/polaris] [--views 100] [--sweep sweep.log]

Reads every finished run in the layout of crossover.py and run.py
(<experiment>/n<n>-t<t>/rep<k>/run.json and runs/) and writes claims.md and
claims.csv under the first directory, one row per cell and claim with the
prediction, the observation and a verdict, and runs.csv, one row per run
with the facts the claims are checked on. When the runs record what a node
sends by kind of message, kinds.csv has one row per run and kind, the mean
over the honest nodes. Several directories are read as
one campaign, so the sizes of one can continue those of another. The
leader of a view is recomputed from the
run's seed with `polaris keygen` (the crs) and HMAC-SHA-256, as
polaris-crypto/src/prf.rs does, so no run has to record it.

Per run (Theorem 5.1 and its proof): every honest node outputs the same
vector (consistency) with its input at its position (validity); honest
decision rounds are within Delta_sim of each other (near-simultaneous
termination); every honest node decided the same view U*, which is at most
the first view X whose leader is honest; a completed view with an honest
leader is accepted (progress and the broadcast's validity); honest nodes
agree on the outcome of every completed view (Claim 1); with pipelined
views, the round at which the last honest node halts is at most
1 + U* c + R + Delta_sim + max over the views u <= U* of the broadcast's
rounds in view u, and at most ceil(latency / c) views started. The
decision round is also compared with the schedule of the views, which
gives it exactly: the largest, over the views u <= U*, of
(u - 1) c + R + the broadcast's rounds in view u when views are pipelined,
and the sum of the views' lengths when they are sequential, a failed view
over WXSD lasting to the end of the epoch after the one its broadcast
delivered in. Under the
crafting leader of eval/attacks.toml, every completed view a Byzantine
node led is invalid when odd (it exposed an honest node) and accepted when
even (a Byzantine one). The bytes a node sends by kind of message add up
to the bytes it sends, every message having a kind. For n parallel WXSD
with a shared election (--shared-election), whose instances take the
leaders of their epochs after the first from one PRF stream: every honest
node decides by one round after the end of the first epoch e >= 2 whose
leader is honest (WXSD's Theorem 5.15 applied to each instance), and under
the WXSD adversary, whose leaders fail their epochs, not before the Commit
phase of epoch e; the epoch's leaders are recomputed like the views'.

Per cell: the share of honest leaders over the first --views views of every
seed against (n - t) / n (the fairness of the election, Module 2) and the
mean of X against n / (n - t); the mean decision round against the
expectation of the per-run bound and against the theorem's form with
Remark 1's (1 / epsilon) lc_BB in place of the maximum; the bytes a node
sends at the run level against the n (L_in + kappa) of the dissemination
step. Across sizes, the compiler's decision round at fixed t / n (the
paper's constant expected latency) next to n parallel broadcasts (their
Theta(log n), Section 1), and the growth of the bytes of both.

With --sweep, the output of the LearnOrExpose sweep
(`cargo test -p polaris-proto --release --test robustness -- --ignored
--nocapture`) is read too: every instance resolved within R rounds
(Lemma 6.1, Termination and Progress) and the proof size against
n (ceil(n / 8) + kappa) bytes, the O(n^2 + n kappa) of the aggregated
polarizers.
"""

import argparse
import csv
import hashlib
import hmac
import json
import math
import statistics
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aggregate  # noqa: E402

LEADER_PRF = b"polaris/v1/leader"
WXSD_LEADER_PRF = b"polaris/v1/bb/wxsd/leader"
SKEW = {"wxsd": 1, "dolev-strong": 0}
SIG_BYTES = 64  # an Ed25519 signature, the kappa of a disclosure
MULTISIG_BYTES = 96  # a BLS multi-signature, the kappa of a polarizer
ACCEPTED = ("accepted", "decided")


def loe_rounds(n, t, mode="paper"):
    """The rounds of a LearnOrExpose instance: the paper's R = ceil(2n / (n - t)) + 1,
    or the two shorter counts `--loe-rounds` offers (diameter, layers)."""
    d = -(-2 * n // (n - t))
    if mode == "diameter":
        return d
    if mode == "layers":
        h = n - t
        return min(max(2 * (n // h), 2 * ((n - 1) // h) + 1), n)
    return d + 1


class Leaders:
    """The leader of every view of a seed, from the crs `polaris keygen`
    derives from it."""

    def __init__(self, polaris):
        self.polaris = polaris
        self.crs = {}
        self.missing = polaris is None or not Path(polaris).exists()

    def key(self, seed):
        if seed not in self.crs:
            with tempfile.TemporaryDirectory() as d:
                subprocess.run([self.polaris, "keygen", "--n", "4", "--t", "2", "--seed", str(seed), "--out", d],
                               check=True, stdout=subprocess.DEVNULL)
                line = next(l for l in Path(d, "keyring.toml").read_text().splitlines() if l.startswith("crs"))
            self.crs[seed] = bytes.fromhex(line.split('"')[1])
        return self.crs[seed]

    def of(self, seed, n, views):
        if self.missing:
            return None
        key = self.key(seed)
        out = []
        for v in range(1, views + 1):
            mac = hmac.new(key, LEADER_PRF + struct.pack("<Q", v), hashlib.sha256).digest()
            out.append(struct.unpack("<Q", mac[:8])[0] % n)
        return out

    def wxsd_epochs(self, seed, n, epochs=64):
        """The leaders of WXSD's epochs 2 to `epochs` under a shared
        election, the same in every instance."""
        if self.missing:
            return None
        key = self.key(seed)
        out = []
        for e in range(2, epochs + 1):
            mac = hmac.new(key, WXSD_LEADER_PRF + struct.pack("<I", e), hashlib.sha256).digest()
            out.append(struct.unpack("<Q", mac[:8])[0] % n)
        return out


def read_run(d, leaders, views):
    """Everything the checks need from one run, or None if it did not finish."""
    meta = json.loads((d / "run.json").read_text())
    if meta.get("status") == "timeout" or (meta.get("mode", "net") == "net" and not meta["ok"]):
        return None
    runs = d / "runs"
    n, t = meta["n"], meta["t"]
    byz_file = runs / "byzantine.json"
    byzantine = set(json.loads(byz_file.read_text())["byzantine"]) if byz_file.exists() else set()
    honest = [j for j in range(n) if j not in byzantine]
    nodes = {}
    for f in sorted(runs.glob("node-*.metrics.jsonl")):
        node = int(f.stem.split("-")[1].split(".")[0])
        summary = next(json.loads(l) for l in f.read_text().splitlines() if '"summary"' in l)
        out = json.loads((runs / f"node-{node}.output.json").read_text())
        nodes[node] = {
            "decision": summary["decision_round"],
            "bytes": summary["bytes_sent"],
            "output": json.dumps(out["output"], sort_keys=True),
            "valid": aggregate.valid(out["output"], honest, meta.get("input_bytes", 0)),
            "views": {tg["tag"]: tg for tg in summary.get("tags", [])},
            "kinds": {k["name"]: (k["msgs_sent"], k["bytes_sent"]) for k in summary.get("kinds", [])},
        }
    if not nodes or any(v["decision"] is None for v in nodes.values()):
        return None
    seed = meta["rep"] + 1
    return {
        "meta": meta, "n": n, "t": t, "seed": seed,
        "honest": honest, "byzantine": byzantine, "nodes": nodes,
        "leaders": leaders.of(seed, n, views),
        "epoch_leaders": leaders.wxsd_epochs(seed, n) if meta.get("shared_election") else None,
    }


def check_run(run):
    """The per-run claims: name -> True, False, or None when not applicable."""
    meta, n, t = run["meta"], run["n"], run["t"]
    nodes = run["nodes"]
    skew = SKEW.get(meta.get("broadcast", "dolev-strong"), 0)
    R = loe_rounds(n, t, meta.get("loe_rounds", "paper"))
    c = meta.get("view_spacing")
    c = R if c is None else c
    ic = meta["protocol"] == "ic"
    decisions = [v["decision"] for v in nodes.values()]
    res = {
        "agreement": len({v["output"] for v in nodes.values()}) == 1,
        "validity": all(v["valid"] for v in nodes.values()) if all(v["valid"] is not None for v in nodes.values()) else None,
        "skew": max(decisions) - min(decisions) <= skew,
        "same_view": None, "first_honest": None, "honest_accepted": None,
        "acceptance": None, "latency": None, "views": None, "schedule": None, "crafted": None,
        "kinds": None, "shared_epoch": None,
    }
    if all(nd["kinds"] for nd in nodes.values()):
        res["kinds"] = all(sum(b for _, b in nd["kinds"].values()) == nd["bytes"] for nd in nodes.values())
    facts = {"decision": max(decisions), "latency": max(decisions) + skew, "c": c, "R": R, "skew": skew}
    if not ic:
        if run.get("epoch_leaders"):
            # The first epoch after the first with an honest leader ends every
            # instance; under the WXSD adversary none ends earlier.
            T = 3 * loe_rounds(n, t)
            e = next((i + 2 for i, l in enumerate(run["epoch_leaders"]) if l not in run["byzantine"]), None)
            facts["epoch"] = e
            if e is not None:
                ok = max(decisions) <= T * e + 1
                if meta.get("adversary") == "wxsd-chaos":
                    ok = ok and min(decisions) >= T * (e - 1) + 2 * T // 3
                res["shared_epoch"] = ok
        return res, facts
    decided = {next((v for v, tg in nd["views"].items() if tg.get("outcome") == "decided"), None) for nd in nodes.values()}
    res["same_view"] = len(decided) == 1 and None not in decided
    u_star = next(iter(decided)) if res["same_view"] else None
    facts["u_star"] = u_star
    all_views = sorted(set().union(*(nd["views"].keys() for nd in nodes.values())))
    facts["views_started"] = len(all_views)

    def outcome(tag):
        o = tag.get("outcome")
        return "accepted" if o in ACCEPTED else o

    # Claim 1: the honest nodes that completed a view agree on its outcome.
    agreed = True
    completed = {}
    for v in all_views:
        outs = {outcome(nd["views"][v]) for nd in nodes.values() if v in nd["views"]
                and nd["views"][v].get("outcome") not in (None, "unfinished")}
        if len(outs) > 1:
            agreed = False
        if outs:
            completed[v] = outs.pop()
    res["acceptance"] = agreed

    leaders = run["leaders"]
    if leaders is not None:
        honest = set(run["honest"])
        x = next((v for v, l in enumerate(leaders, start=1) if l in honest), None)
        facts["x"] = x
        if u_star is not None:
            res["first_honest"] = x is None or u_star <= x
        res["honest_accepted"] = all(completed[v] == "accepted" for v in completed
                                     if v <= len(leaders) and leaders[v - 1] in honest)
        # Under the crafting leader (eval/attacks.toml), a Byzantine leader's
        # view exposes an honest node when odd, a Byzantine one when even.
        if meta.get("adversary") == "crafting-leader":
            res["crafted"] = all(
                completed[v] == ("invalid" if v % 2 else "accepted")
                for v in completed if v <= len(leaders) and leaders[v - 1] not in honest)

    # The broadcast's rounds in each completed view, the largest over the honest nodes.
    bb = {}
    for v in completed:
        ends = [nd["views"][v]["ended"] - nd["views"][v]["started"] - R + 1 for nd in nodes.values()
                if v in nd["views"] and nd["views"][v].get("outcome") not in (None, "unfinished")]
        bb[v] = max(ends)
    facts["bb"] = bb
    if c > 0 and u_star is not None and all(v in bb for v in range(1, u_star + 1)):
        facts["bound"] = 1 + u_star * c + R + skew + max(bb[v] for v in range(1, u_star + 1))
        res["latency"] = facts["latency"] <= facts["bound"]
        res["views"] = facts["views_started"] <= math.ceil(facts["latency"] / c)
    # The decision round from the schedule of the views alone. View u starts
    # c (u - 1) rounds after view 1 and ends R + its broadcast's rounds
    # later, and the decision waits for every view up to U*. Sequential
    # views follow one another; over WXSD a view that fails hands over at
    # the end of the epoch after the one its broadcast delivered in, an
    # epoch being three phases of the paper's R rounds.
    if u_star is not None and all(v in bb for v in range(1, u_star + 1)):
        if c > 0:
            facts["schedule"] = max((v - 1) * c + R + bb[v] for v in range(1, u_star + 1))
        elif meta.get("broadcast") == "wxsd":
            epoch = 3 * loe_rounds(n, t)
            failed = sum(R + (math.ceil(bb[v] / epoch) + 1) * epoch for v in range(1, u_star))
            facts["schedule"] = failed + R + bb[u_star]
        if "schedule" in facts:
            res["schedule"] = facts["decision"] == facts["schedule"]
    return res, facts


CHECKS = [
    ("agreement", "consistency"),
    ("validity", "vector-validity"),
    ("skew", "decisions within Delta_sim"),
    ("same_view", "one decided view U*"),
    ("first_honest", "U* <= X"),
    ("honest_accepted", "honest leaders accepted"),
    ("acceptance", "Claim 1"),
    ("latency", "latency bound"),
    ("views", "views <= ceil(lat / c)"),
    ("schedule", "decision = view schedule"),
    ("crafted", "crafted views"),
    ("kinds", "bytes = sum over kinds"),
    ("shared_epoch", "first honest epoch"),
]


RUN_FIELDS = ("experiment", "protocol", "n", "t", "seed", "input_bytes", "decision", "latency", "u_star", "x",
              "epoch", "views_started", "bound", "bb_max", "bb_views", "bytes", "failed")


def run_row(run, res, facts):
    """One run's facts for runs.csv: what the figures and the per-cell
    rows are made of."""
    bb = facts.get("bb", {})
    u_star = facts.get("u_star") or 0
    return {
        "experiment": run["meta"]["experiment"], "protocol": run["meta"]["protocol"],
        "n": run["n"], "t": run["t"], "seed": run["seed"],
        "input_bytes": run["meta"].get("input_bytes", 0),
        "decision": facts["decision"], "latency": facts["latency"],
        "u_star": facts.get("u_star"), "x": facts.get("x"), "epoch": facts.get("epoch"),
        "views_started": facts.get("views_started"), "bound": facts.get("bound"),
        "bb_max": max((bb[v] for v in range(1, u_star + 1) if v in bb), default=None),
        "bb_views": ";".join(f"{v}:{bb[v]}" for v in sorted(bb)),
        "bytes": statistics.mean(nd["bytes"] for nd in run["nodes"].values()),
        "failed": ";".join(k for k, v in res.items() if v is False),
    }


KIND_FIELDS = ("experiment", "protocol", "n", "t", "seed", "input_bytes", "kind", "msgs", "bytes")


def kind_rows(run):
    """One row per kind of message the run's honest nodes sent, for
    kinds.csv: the mean messages and bytes over the nodes."""
    nodes = list(run["nodes"].values())
    rows = []
    for kind in sorted(set().union(*(nd["kinds"] for nd in nodes))):
        rows.append({
            "experiment": run["meta"]["experiment"], "protocol": run["meta"]["protocol"],
            "n": run["n"], "t": run["t"], "seed": run["seed"],
            "input_bytes": run["meta"].get("input_bytes", 0), "kind": kind,
            "msgs": statistics.mean(nd["kinds"].get(kind, (0, 0))[0] for nd in nodes),
            "bytes": statistics.mean(nd["kinds"].get(kind, (0, 0))[1] for nd in nodes),
        })
    return rows


def summarize(cell, runs, results, views):
    """One cell's row: pass counts, the election, the latency and the bytes."""
    exp, n, t = cell
    meta = runs[0]["meta"]
    R = loe_rounds(n, t, meta.get("loe_rounds", "paper"))
    eps = (n - t) / n
    row = {"experiment": exp, "n": n, "t": t, "runs": len(runs), "protocol": meta["protocol"],
           "broadcast": meta.get("broadcast", "dolev-strong"), "R": R}
    for key, _ in CHECKS:
        vals = [r[key] for r, _ in results]
        row[f"{key}_pass"] = sum(1 for v in vals if v is True)
        row[f"{key}_total"] = sum(1 for v in vals if v is not None)
    decisions = [f["decision"] for _, f in results]
    row["decision_mean"] = statistics.mean(decisions)
    row["decision_sd"] = statistics.stdev(decisions) if len(decisions) > 1 else 0.0
    row["decision_max"] = max(decisions)
    bytes_sent = [statistics.mean(nd["bytes"] for nd in r["nodes"].values()) for r in runs]
    row["bytes_mean"] = statistics.mean(bytes_sent)
    if meta["protocol"] != "ic":
        return row

    # Fairness over the first `views` views of every seed, and the mean of X.
    if runs[0]["leaders"] is not None:
        honest_views = sum(sum(1 for l in r["leaders"] if l in set(r["honest"])) for r in runs)
        row["honest_share"] = honest_views / (views * len(runs))
        row["honest_share_expected"] = eps
        sd = math.sqrt(eps * (1 - eps) / (views * len(runs)))
        row["honest_share_ok"] = abs(row["honest_share"] - eps) <= 3 * sd
        xs = [f["x"] if f.get("x") is not None else views + 1 for _, f in results]
        row["x_mean"] = statistics.mean(xs)
        row["x_expected"] = 1 / eps
        sd = math.sqrt(1 - eps) / eps / math.sqrt(len(xs))
        row["x_ok"] = abs(row["x_mean"] - 1 / eps) <= 3 * sd

    # The latency bound in expectation.
    bounds = [f["bound"] for _, f in results if "bound" in f]
    if bounds:
        row["bound_mean"] = statistics.mean(bounds)
        all_bb = [v for _, f in results for v in f["bb"].values()]
        row["bb_mean"] = statistics.mean(all_bb)
        c = results[0][1]["c"]
        skew = results[0][1]["skew"]
        row["theorem_bound"] = 1 + c / eps + R + skew + row["bb_mean"] / eps
        row["latency_mean"] = statistics.mean(f["latency"] for _, f in results)
    starts = [f["views_started"] for _, f in results]
    row["views_mean"] = statistics.mean(starts)

    # The dissemination step: n (L_in + kappa) bytes per node, per the theorem's n^2 (L_in + kappa).
    run_level = []
    for r in runs:
        for nd in r["nodes"].values():
            tagged = sum(tg["bytes_sent"] for tg in nd["views"].values())
            run_level.append(nd["bytes"] - tagged)
    size = meta.get("input_bytes", 0) or len(aggregate.ic_input(0, 0))
    row["run_level_mean"] = statistics.mean(run_level)
    row["run_level_expected"] = (n - 1) * (size + SIG_BYTES)
    row["run_level_ratio"] = row["run_level_mean"] / row["run_level_expected"]
    return row


def read_sweep(path):
    """The sweep's table: (n, t, seed, R, resolved, proof bytes)."""
    rows = []
    for line in Path(path).read_text().splitlines():
        parts = line.split()
        if len(parts) < 11:
            continue
        try:
            n, t, _, seed, R, res = (int(x) for x in parts[:6])
            rows.append((n, t, seed, R, res, int(parts[8])))
        except ValueError:
            continue
    return rows


def fmt(x, digits=1):
    if x is None or x == "":
        return "-"
    if isinstance(x, bool):
        return "yes" if x else "NO"
    if isinstance(x, int):
        return f"{x:,}"
    if isinstance(x, float):
        return f"{x:,.{digits}f}"
    return str(x)


def passes(row, key):
    total = row[f"{key}_total"]
    return "-" if total == 0 else f"{row[f'{key}_pass']}/{total}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", nargs="+", help="results directories, read as one campaign")
    ap.add_argument("--polaris", default="target/release/polaris", help="for the crs of each seed")
    ap.add_argument("--views", type=int, default=100, help="views whose leaders are drawn per seed")
    ap.add_argument("--sweep", help="output of the LearnOrExpose sweep")
    args = ap.parse_args()
    roots = [Path(r) for r in args.results]
    root = roots[0]
    leaders = Leaders(args.polaris)
    if leaders.missing:
        print(f"{args.polaris} not found: the checks that need the leaders are skipped")

    cells = defaultdict(list)
    skipped = 0
    for run_json in sorted(f for r in roots for f in r.glob("*/n*-t*/rep*/run.json")):
        r = read_run(run_json.parent, leaders, args.views)
        if r is None:
            skipped += 1
            continue
        cells[(r["meta"]["experiment"], r["n"], r["t"])].append(r)
    if skipped:
        print(f"skipped {skipped} unfinished run(s)")

    rows = []
    run_rows = []
    by_kind = []
    failures = []
    for cell in sorted(cells):
        runs = cells[cell]
        results = [check_run(r) for r in runs]
        for r, (res, facts) in zip(runs, results):
            for key, label in CHECKS:
                if res[key] is False:
                    failures.append(f"{cell[0]} n={cell[1]} t={cell[2]} seed {r['seed']}: {label}")
            run_rows.append(run_row(r, res, facts))
            by_kind.extend(kind_rows(r))
        rows.append(summarize(cell, runs, results, args.views))

    fields = sorted({k for row in rows for k in row}, key=lambda k: (k not in ("experiment", "n", "t", "runs"), k))
    with open(root / "claims.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    with open(root / "runs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(RUN_FIELDS))
        w.writeheader()
        w.writerows(run_rows)
    if by_kind:
        with open(root / "kinds.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(KIND_FIELDS))
            w.writeheader()
            w.writerows(by_kind)

    lines = ["# The paper's claims against the runs", "",
             f"{sum(len(v) for v in cells.values())} finished runs in {len(cells)} cells; "
             f"{len(failures)} failed check(s).", ""]
    if failures:
        lines += ["Failures:", ""] + [f"- {f}" for f in failures] + [""]

    lines += ["## Per run (passed / applicable)", "",
              "| experiment | n | t | runs | " + " | ".join(label for _, label in CHECKS) + " |",
              "| --- | --- | --- | --- | " + " | ".join("---" for _ in CHECKS) + " |"]
    for row in rows:
        lines.append(f"| {row['experiment']} | {row['n']} | {row['t']} | {row['runs']} | "
                     + " | ".join(passes(row, key) for key, _ in CHECKS) + " |")

    ic_rows = [row for row in rows if row["protocol"] == "ic"]
    if any("honest_share" in row for row in ic_rows):
        lines += ["", f"## Leader election, over the first {args.views} views of every seed", "",
                  "| experiment | n | t | honest leaders | (n - t) / n | ok | mean X | n / (n - t) | ok |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        for row in ic_rows:
            if "honest_share" in row:
                lines.append(f"| {row['experiment']} | {row['n']} | {row['t']} | {fmt(row['honest_share'], 3)} | "
                             f"{fmt(row['honest_share_expected'], 3)} | {fmt(row['honest_share_ok'])} | "
                             f"{fmt(row['x_mean'], 2)} | {fmt(row['x_expected'], 2)} | {fmt(row['x_ok'])} |")

    lines += ["", "## Latency, in rounds", "",
              "Decision: the last honest node's decision round. Per-run bound: "
              "1 + U* c + R + Delta_sim + max_{u <= U*} Lat_BB_u, with the rounds the "
              "broadcast took in each view. Theorem: the same with E[X] = n / (n - t) "
              "and Remark 1's (1 / epsilon) lc_BB, lc_BB being the mean over the "
              "completed views.", "",
              "| experiment | n | t | R | decision | sd | max | views | per-run bound | lc_BB | theorem |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for row in rows:
        lines.append(f"| {row['experiment']} | {row['n']} | {row['t']} | {row['R']} | "
                     f"{fmt(row['decision_mean'])} | {fmt(row['decision_sd'])} | {row['decision_max']} | "
                     f"{fmt(row.get('views_mean'))} | {fmt(row.get('bound_mean'))} | "
                     f"{fmt(row.get('bb_mean'))} | {fmt(row.get('theorem_bound'))} |")

    lines += ["", "## Across sizes, at fixed t / n", "",
              "The compiler's decision round should not grow with n; n parallel "
              "broadcasts' grows like log n. Bytes: mean per honest node, and the "
              "slope of log2(bytes) in log2(n) between the smallest and largest n.", "",
              "| experiment | t / n | " + " | ".join(f"n = {n}" for n in sorted({row['n'] for row in rows}))
              + " | bytes " + " | bytes ".join(f"n = {n}" for n in sorted({row['n'] for row in rows})) + " | slope |",
              "| --- | --- | " + " | ".join("---" for _ in range(2 * len({row['n'] for row in rows}) + 1)) + " |"]
    sizes = sorted({row["n"] for row in rows})
    by_ratio = defaultdict(dict)
    for row in rows:
        by_ratio[(row["experiment"], round(row["t"] / row["n"], 3))][row["n"]] = row
    for (exp, ratio), per_n in sorted(by_ratio.items()):
        ns = sorted(per_n)
        slope = (math.log2(per_n[ns[-1]]["bytes_mean"]) - math.log2(per_n[ns[0]]["bytes_mean"])) / (
            math.log2(ns[-1]) - math.log2(ns[0])) if len(ns) > 1 else None
        lines.append(f"| {exp} | {ratio:.3f} | "
                     + " | ".join(fmt(per_n[n]["decision_mean"]) if n in per_n else "-" for n in sizes) + " | "
                     + " | ".join(fmt(per_n[n]["bytes_mean"], 0) if n in per_n else "-" for n in sizes)
                     + f" | {fmt(slope, 2)} |")

    if any("run_level_mean" in row for row in ic_rows):
        lines += ["", "## The dissemination step", "",
                  "Bytes a node sends outside every view, against (n - 1) (L_in + 64) for its "
                  "signed input to everyone; above 1 when disclosures or accusations are shared.", "",
                  "| experiment | n | t | run level | (n - 1) (L_in + 64) | ratio |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for row in ic_rows:
            if "run_level_mean" in row:
                lines.append(f"| {row['experiment']} | {row['n']} | {row['t']} | {fmt(row['run_level_mean'], 0)} | "
                             f"{row['run_level_expected']} | {fmt(row['run_level_ratio'], 2)} |")

    if args.sweep:
        sweep = read_sweep(args.sweep)
        lines += ["", "## LearnOrExpose sweep", "",
                  "Every instance resolved within R rounds, and the proof against "
                  "n (ceil(n / 8) + 96) bytes: a signer set and a multi-signature per party.", "",
                  "| n | t | instances | resolved <= R | largest resolution | largest proof | bound | ratio |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        by_size = defaultdict(list)
        for n, t, seed, R, res, proof in sweep:
            by_size[(n, t)].append((R, res, proof))
        for (n, t), items in sorted(by_size.items()):
            within = sum(1 for R, res, _ in items if res <= R)
            bound = n * (math.ceil(n / 8) + MULTISIG_BYTES)
            largest = max(p for _, _, p in items)
            lines.append(f"| {n} | {t} | {len(items)} | {within}/{len(items)} | {max(r for _, r, _ in items)} | "
                         f"{largest} | {bound} | {largest / bound:.2f} |")

    (root / "claims.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
