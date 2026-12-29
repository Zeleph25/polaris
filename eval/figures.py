#!/usr/bin/env python3
"""The figures of the evaluation notes, from the campaigns' CSVs.

    figures.py <results-dir> <out-dir>

<results-dir> holds crossover/, claims/ and attacks/ with summary.csv,
claims.csv, runs.csv (and crossover/crossover.csv) as eval/claims.py and
eval/crossover_report.py write them, scale/ with the claims.csv and
runs.csv of the crossover and scaling campaigns read as one (n = 16 and
up), spacing/ and lin/ with the runs.csv of the view-spacing and
input-size campaigns, election/ with the claims.csv of n parallel WXSD
with one election, sweep.log (the table of the full LearnOrExpose
sweep) and chain.log (the table of the chain_of_cliques test), both from
`cargo test ... -- --nocapture`. Every number in a figure comes from
those files; the titles summarize them, and the numbers in the titles of
the latency, bytes, view-spacing and input-size figures are computed
from them.
"""

import csv
import math
import re
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(sys.argv[1])
OUT = Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.size": 10, "axes.titlesize": 11, "axes.labelsize": 10, "legend.fontsize": 8,
    "figure.dpi": 150, "savefig.dpi": 200, "axes.grid": True, "grid.alpha": 0.3,
})
RATIOS = [(0.5, "t = n/2"), (0.625, "t = 5n/8"), (0.75, "t = 3n/4")]
COLORS = {0.5: "#1f77b4", 0.625: "#ff7f0e", 0.75: "#d62728"}
INK = "#191919"
# The constructions, the same in every figure: the hue says how the views
# run, the marker's fill whether disclosures are shared; the baseline is
# drawn in ink, dashed.
VARIANTS = {
    "ic": ("pipelined", "#257de0", "o", True),
    "ic-share": ("pipelined, shared disclosures", "#257de0", "o", False),
    "ic-seq": ("sequential", "#f47230", "s", True),
    "ic-seq-share": ("sequential, shared disclosures", "#f47230", "s", False),
    "par": ("n parallel WXSD", INK, "x", True),
}


def variant_style(variant):
    """Line and marker arguments of a construction."""
    _, color, marker, filled = VARIANTS[variant]
    if variant == "par":
        return dict(color=color, marker=marker, markersize=6, linestyle="--", linewidth=1.6)
    return dict(color=color, marker=marker, markersize=7.5 if filled else 6.5, linewidth=1.8,
                markerfacecolor=color if filled else "white",
                markeredgecolor="white" if filled else color, markeredgewidth=1.2 if filled else 1.4)


def read(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def save(fig, name):
    for ext in ("png", "pdf"):
        fig.savefig(OUT / f"{name}.{ext}", bbox_inches="tight")
    plt.close(fig)
    print("wrote", OUT / f"{name}.png")


crossover_summary = read(ROOT / "crossover" / "summary.csv")
crossover_claims = read(ROOT / "crossover" / "claims.csv")
crossover_table = read(ROOT / "crossover" / "crossover.csv")
claims_claims = read(ROOT / "claims" / "claims.csv")
claims_runs = read(ROOT / "claims" / "runs.csv")
attacks_summary = read(ROOT / "attacks" / "summary.csv")
scale_claims = read(ROOT / "scale" / "claims.csv")
scale_runs = read(ROOT / "scale" / "runs.csv")
spacing_runs = read(ROOT / "spacing" / "runs.csv") if (ROOT / "spacing" / "runs.csv").exists() else []
lin_runs = read(ROOT / "lin" / "runs.csv") if (ROOT / "lin" / "runs.csv").exists() else []
election_claims = read(ROOT / "election" / "claims.csv") if (ROOT / "election" / "claims.csv").exists() else []


def cell(rows, exp, n, t):
    for r in rows:
        if r["experiment"] == exp and int(r["n"]) == n and int(r["t"]) == t:
            return r
    return None


SIZES = [16, 32, 64]
ALL_SIZES = sorted({int(r["n"]) for r in scale_claims})


def ci(sd, runs):
    return 1.96 * float(sd) / math.sqrt(float(runs))


def compiler_cell(attack, n, t):
    """The compiler's cell with the most seeds: the claims campaign up to
    n = 64 (200 or 50 seeds), the scaling campaign beyond (40, 10, 5)."""
    r = cell(claims_claims, f"{attack}-ic", n, t)
    return r if r is not None else cell(scale_claims, f"{attack}-ic", n, t)


def seed_counts():
    """The compiler's seeds per point of the latency figure, by n."""
    by_n = defaultdict(set)
    for attack in ["chaos", "mixed"]:
        for n in ALL_SIZES:
            for ratio, _ in RATIOS:
                r = compiler_cell(attack, n, int(n * ratio))
                if r is not None:
                    by_n[n].add(int(r["runs"]))
    parts = []
    for n in ALL_SIZES:
        if by_n[n]:
            lo, hi = min(by_n[n]), max(by_n[n])
            parts.append(f"{lo} at {n}" if lo == hi else f"{lo}-{hi} at {n}")
    return ", ".join(parts)


# 1. Decision rounds against n: compiler (200 seeds) flat, n parallel WXSD rising.
def figure_latency():
    fig, axes = plt.subplots(1, 2, figsize=(9.5, 3.8), sharey=False)
    for ax, attack in zip(axes, ["chaos", "mixed"]):
        for ratio, label in RATIOS:
            xs, ys, es = [], [], []
            for n in ALL_SIZES:
                t = int(n * ratio)
                r = compiler_cell(attack, n, t)
                if r is None:
                    continue
                xs.append(n)
                ys.append(float(r["decision_mean"]))
                es.append(ci(r["decision_sd"], r["runs"]))
            ax.errorbar(xs, ys, yerr=es, marker="o", color=COLORS[ratio], label=f"compiler, {label}", capsize=3)
            xs, ys, es = [], [], []
            for n in ALL_SIZES:
                t = int(n * ratio)
                r = cell(scale_claims, f"{attack}-par", n, t)
                if r is None:
                    continue
                xs.append(n)
                ys.append(float(r["decision_mean"]))
                es.append(ci(r["decision_sd"], r["runs"]))
            ax.errorbar(xs, ys, yerr=es, marker="s", linestyle="--", color=COLORS[ratio],
                        label=f"n parallel WXSD, {label}", capsize=3)
        ax.set_xscale("log", base=2)
        ax.set_xticks(ALL_SIZES)
        ax.set_xticklabels([str(s) for s in ALL_SIZES])
        ax.set_xlabel("n")
        ax.set_ylabel("decision round (mean, 95% CI)")
        ax.set_title(f"{'WXSD attack' if attack == 'chaos' else 'mixed attack'}")
        ax.set_ylim(bottom=0)
    axes[0].legend(ncol=3, loc="upper center", bbox_to_anchor=(1.1, -0.2), fontsize=7)
    fig.suptitle(f"Expected latency, n = {ALL_SIZES[0]} to {ALL_SIZES[-1]}: constant for the compiler, "
                 f"rising for parallel repetition\n(seeds per point: {seed_counts()})", y=1.04)
    save(fig, "latency_vs_n")


# 2. Bytes per honest node against n, and the baseline/compiler ratio with bootstrap intervals.
def run_bytes(exp, n, t):
    return [float(r["bytes"]) for r in scale_runs
            if r["experiment"] == exp and int(r["n"]) == n and int(r["t"]) == t]


def bootstrap_ratio(a, b, k=2000, seed=1):
    """mean(a) / mean(b) with a 95% bootstrap interval."""
    import random
    rng = random.Random(seed)
    point = sum(a) / len(a) / (sum(b) / len(b))
    samples = []
    for _ in range(k):
        ra = [rng.choice(a) for _ in a]
        rb = [rng.choice(b) for _ in b]
        samples.append(sum(ra) / len(ra) / (sum(rb) / len(rb)))
    samples.sort()
    return point, samples[int(0.025 * k)], samples[int(0.975 * k)]


def figure_bytes():
    compiler = [v for v in VARIANTS if v != "par"]
    fig, axes = plt.subplots(1, 2, figsize=(9.5, 3.8))
    ax = axes[0]
    ratio = 0.75
    slopes = {}
    for variant in ["par"] + compiler:
        label = VARIANTS[variant][0] if variant == "par" else f"compiler, {VARIANTS[variant][0]}"
        xs, ys = [], []
        for n in ALL_SIZES:
            r = cell(scale_claims, f"chaos-{variant}", n, int(n * ratio))
            if r is None:
                continue
            xs.append(n)
            ys.append(float(r["bytes_mean"]) / 1e6)
        if xs:
            slope = math.log2(ys[-1] / ys[0]) / math.log2(xs[-1] / xs[0])
            slopes[variant] = slope
            ax.plot(xs, ys, label=f"{label} (n^{slope:.1f})", **variant_style(variant))
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks(ALL_SIZES)
    ax.set_xticklabels([str(s) for s in ALL_SIZES])
    ax.set_xlabel("n")
    ax.set_ylabel("MB sent per honest node")
    ax.set_title("WXSD attack, t = 3n/4", fontsize=9.5)
    ax.legend(fontsize=6.5, loc="upper center", bbox_to_anchor=(0.5, -0.22))
    ax = axes[1]
    for construction in compiler:
        label = VARIANTS[construction][0]
        for ratio, rlabel in [(0.5, "t = n/2"), (0.75, "t = 3n/4")]:
            xs, ys, lo, hi = [], [], [], []
            for n in ALL_SIZES:
                t = int(n * ratio)
                a, b = run_bytes("chaos-par", n, t), run_bytes(f"chaos-{construction}", n, t)
                if not a or not b:
                    continue
                point, low, high = bootstrap_ratio(a, b)
                xs.append(n)
                ys.append(point)
                lo.append(point - low)
                hi.append(high - point)
            if xs:
                style = variant_style(construction)
                style["linestyle"] = "-" if ratio == 0.75 else ":"
                ax.errorbar(xs, ys, yerr=[lo, hi], capsize=2, label=f"{label}, {rlabel}", **style)
    ax.axhline(1, color="gray", linewidth=0.8)
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks([16, 32, 64, 128])
    ax.set_xticklabels(["16", "32", "64", "128"])
    ax.set_xlabel("n")
    ax.set_ylabel("bytes of n parallel WXSD / bytes of the compiler")
    ax.set_title("Advantage in bytes (95% bootstrap CI; the baseline stops at 128)", fontsize=9.5)
    ax.legend(fontsize=6.5, ncol=2, loc="upper center", bbox_to_anchor=(0.5, -0.22))
    fig.suptitle(f"Communication: n^{slopes['ic']:.1f} against n^{slopes['par']:.1f} per node, "
                 f"so the advantage grows like n^{slopes['par'] - slopes['ic']:.1f}", y=1.02)
    save(fig, "bytes_vs_n")


# 3. Measured latency against the per-run bound and the theorem's form.
def figure_bounds():
    fig, axes = plt.subplots(1, 2, figsize=(1.1 * len(ALL_SIZES) + 4.5, 3.8), sharey=True)
    for ax, attack in zip(axes, ["chaos", "mixed"]):
        labels, measured, bound, theorem, err = [], [], [], [], []
        for n in ALL_SIZES:
            for ratio, _ in RATIOS:
                t = int(n * ratio)
                r = compiler_cell(attack, n, t)
                if r is None or not r.get("theorem_bound"):
                    continue
                labels.append(f"{n}/{t}")
                measured.append(float(r["decision_mean"]))
                err.append(1.96 * float(r["decision_sd"]) / math.sqrt(float(r["runs"])))
                bound.append(float(r["bound_mean"]))
                theorem.append(float(r["theorem_bound"]))
        x = range(len(labels))
        w = 0.27
        ax.bar([i - w for i in x], measured, w, yerr=err, label="measured mean", color="#2ca02c", capsize=2)
        ax.bar(list(x), bound, w, label="per-run bound, mean", color="#ff7f0e")
        ax.bar([i + w for i in x], theorem, w, label="theorem, (1/eps) lc_BB form", color="#9467bd")
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels, rotation=60, fontsize=7)
        ax.set_xlabel("n / t")
        ax.set_title("WXSD attack" if attack == "chaos" else "mixed attack")
    axes[0].set_ylabel("rounds")
    axes[0].legend(fontsize=7)
    fig.suptitle(f"Latency bound of Theorem 5.1, n = {ALL_SIZES[0]} to {ALL_SIZES[-1]}: "
                 "measured against the two forms of the bound", y=1.02)
    save(fig, "latency_bounds")


# 4. Tails: the decision round and X against geometric laws, n = 32, t = 24.
def figure_tails():
    fig, axes = plt.subplots(1, 2, figsize=(9.5, 3.6))
    ax = axes[0]
    for attack, color in [("chaos", "#d62728"), ("mixed", "#1f77b4")]:
        for n, t, style in [(16, 12, ":"), (32, 24, "-")]:
            ds = sorted(float(r["decision"]) for r in claims_runs
                        if r["experiment"] == f"{attack}-ic" and int(r["n"]) == n and int(r["t"]) == t)
            if not ds:
                continue
            m = len(ds)
            ys = [(m - i) / m for i in range(m)]
            ax.step(ds, ys, where="post", color=color, linestyle=style,
                    label=f"{'WXSD' if attack == 'chaos' else 'mixed'} attack, n = {n}, t = {t} ({m} seeds)")
    ax.set_yscale("log")
    ax.set_xlabel("k, rounds")
    ax.set_ylabel("P(decision round > k)")
    ax.set_title("Tail of the decision round")
    ax.legend(fontsize=7)
    ax = axes[1]
    for n, t, color in [(16, 8, COLORS[0.5]), (16, 10, COLORS[0.625]), (16, 12, COLORS[0.75])]:
        xs = sorted(int(float(r["x"])) for r in claims_runs
                    if r["experiment"] == "chaos-ic" and int(r["n"]) == n and int(r["t"]) == t and r["x"])
        if not xs:
            continue
        m = len(xs)
        ks = list(range(0, max(xs) + 1))
        surv = [sum(1 for v in xs if v > k) / m for k in ks]
        ax.plot(ks, surv, marker="o", markersize=3, linestyle="none", color=color, label=f"measured, t = {t}")
        ax.plot(ks, [(t / n) ** k for k in ks], color=color, linewidth=1, label=f"(t/n)^k, t = {t}")
    ax.set_yscale("log")
    ax.set_xlabel("k, views")
    ax.set_ylabel("P(X > k)")
    ax.set_title("First view with an honest leader, n = 16 (200 seeds)")
    ax.legend(fontsize=7)
    fig.suptitle("Geometric tails: of the decision round, and of X against (t/n)^k", y=1.02)
    save(fig, "tails")


# 5. The chain of cliques: resolution round against R and the layer count.
def figure_chain():
    path = ROOT / "chain.log"
    if not path.exists():
        print("no chain.log")
        return
    data = []
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0].isdigit():
            n, t, R, layers, cliques, resolved = (int(x) for x in parts[:6])
            data.append((n, t, R, layers, resolved))
    if not data:
        print("chain.log has no table")
        return
    fig, ax = plt.subplots(figsize=(7.5, 3.2))
    labels = [f"{n}/{t}" for n, t, _, _, _ in data]
    x = range(len(data))
    w = 0.27
    ax.bar([i - w for i in x], [d[2] for d in data], w, label="R = ceil(2n/(n-t)) + 1", color="#9467bd")
    ax.bar(list(x), [d[3] for d in data], w, label="layer count k_max", color="#ff7f0e")
    ax.bar([i + w for i in x], [d[4] for d in data], w, label="round the chain is resolved at", color="#2ca02c")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_xlabel("n / t")
    ax.set_ylabel("rounds")
    ax.set_title("LearnOrExpose against the chain of cliques: within the layer count (below it for n - t > 1), R - 2 or less")
    ax.legend(fontsize=8)
    save(fig, "chain_vs_r")


# 6. Decision rounds under the targeted compiler attacks against the random ones.
def figure_attacks():
    fig, ax = plt.subplots(figsize=(8, 3.4))
    series = [("chaos-ic", crossover_summary, "WXSD attack (chaos)"), ("mixed-ic", crossover_summary, "mixed attack"),
              ("split-ic", attacks_summary, "split-disclose"), ("crafting-ic", attacks_summary, "crafting-leader"),
              ("boundary-ic", attacks_summary, "boundary-commit")]
    labels = [f"{n}/{int(n * r)}" for n in SIZES for r, _ in RATIOS]
    w = 0.16
    for k, (exp, rows, label) in enumerate(series):
        ys, es = [], []
        for n in SIZES:
            for ratio, _ in RATIOS:
                r = cell(rows, exp, n, int(n * ratio))
                ys.append(float(r["decision_round_mean"]) if r else 0)
                es.append(1.96 * float(r["decision_round_std"]) / math.sqrt(float(r["reps"])) if r else 0)
        ax.bar([i + (k - 2) * w for i in range(len(labels))], ys, w, yerr=es, capsize=1.5, label=label)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=45)
    ax.set_xlabel("n / t")
    ax.set_ylabel("decision round (mean, 95% CI)")
    ax.set_title("The compiler under the targeted attacks, 20 seeds each, every check passed")
    ax.legend(fontsize=7, ncol=5, loc="upper center", bbox_to_anchor=(0.5, -0.32))
    save(fig, "attacks")


# 7. The LearnOrExpose sweep: resolution and proof size against n.
def figure_sweep():
    path = ROOT / "sweep.log"
    if not path.exists():
        print("no sweep.log")
        return
    by = defaultdict(list)
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 11 and parts[0].isdigit():
            try:
                n, t, _, _, R, res = (int(x) for x in parts[:6])
                by[(n, t)].append((R, res, int(parts[8])))
            except ValueError:
                pass
    if not by:
        print("sweep.log has no table")
        return
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    keys = sorted(by)
    labels = [f"{n}/{t}" for n, t in keys]
    ax = axes[0]
    ax.bar(range(len(keys)), [by[k][0][0] for k in keys], 0.4, label="R", color="#9467bd")
    ax.bar([i + 0.4 for i in range(len(keys))], [max(r for _, r, _ in by[k]) for k in keys], 0.4,
           label="largest resolution round", color="#2ca02c")
    ax.set_xticks([i + 0.2 for i in range(len(keys))])
    ax.set_xticklabels(labels, rotation=45)
    ax.set_ylabel("rounds")
    ax.set_title("Random adversaries: resolved within R")
    ax.legend()
    ax = axes[1]
    ns = sorted({n for n, _ in keys})
    ax.plot([n for n, t in keys], [max(p for _, _, p in by[k]) for k in keys], "o", label="largest proof seen")
    ax.plot(ns, [n * (math.ceil(n / 8) + 96) for n in ns], "-", label="n (ceil(n/8) + 96) bytes")
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xlabel("n")
    ax.set_ylabel("bytes")
    ax.set_title("Proof size, O(n^2 + n kappa)")
    ax.legend()
    save(fig, "sweep")


# 8. View spacing: decision round and bytes against c, with c = 0 (sequential views) at the right.
SEQ_X = 256


def loe_rounds(n, t):
    return math.ceil(2 * n / (n - t)) + 1


def spacing_cells():
    """(attack, n, t) -> {c: [run rows]} for the view-spacing campaign."""
    cells = defaultdict(lambda: defaultdict(list))
    for r in spacing_runs:
        m = re.fullmatch(r"(chaos|mixed)-ic-c(\d+)", r["experiment"])
        if m:
            cells[(m.group(1), int(r["n"]), int(r["t"]))][int(m.group(2))].append(r)
    return cells


def paired_ratio(rows_c, rows_1, key):
    """mean over seeds of value(c) / value(c = 1), with its 95% CI; the seeds are shared."""
    base = {r["seed"]: float(r[key]) for r in rows_1}
    ratios = [float(r[key]) / base[r["seed"]] for r in rows_c if r["seed"] in base]
    m = sum(ratios) / len(ratios)
    sd = (sum((x - m) ** 2 for x in ratios) / max(len(ratios) - 1, 1)) ** 0.5
    return m, 1.96 * sd / math.sqrt(len(ratios))


def figure_spacing():
    if not spacing_runs:
        print("no spacing runs")
        return
    cells = spacing_cells()
    spacings = sorted({c for by_c in cells.values() for c in by_c}, key=lambda c: c or math.inf)
    position = {c: (c if c else SEQ_X) for c in spacings}
    widest = max(c for c in spacings if c)
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.8))
    markers = {("chaos", 64): ("o", "-"), ("chaos", 128): ("s", "-"), ("mixed", 64): ("^", "--")}
    up_to_r, seq_rounds, seq_bytes = [], [], []
    for (attack, n, t), by_c in sorted(cells.items()):
        ratio = t / n
        marker, ls = markers.get((attack, n), ("D", "-" if attack == "chaos" else "--"))
        label = f"{'WXSD' if attack == 'chaos' else 'mixed'} attack, n = {n}, t = {t} ({len(by_c[1])} seeds)"
        here = [c for c in spacings if c in by_c]
        xs = [position[c] for c in here]

        def mean_of(c, key, by_c=by_c):
            return sum(float(r[key]) for r in by_c[c]) / len(by_c[c])

        # (a) decision round, absolute
        ys, es = [], []
        for c in here:
            ds = [float(r["decision"]) for r in by_c[c]]
            m = sum(ds) / len(ds)
            sd = (sum((x - m) ** 2 for x in ds) / (len(ds) - 1)) ** 0.5
            ys.append(m)
            es.append(1.96 * sd / math.sqrt(len(ds)))
        axes[0].errorbar(xs, ys, yerr=es, marker=marker, linestyle=ls, color=COLORS[ratio], capsize=2,
                         elinewidth=0.6, alpha=0.9, label=label)
        # (b) decision round relative to c = 1, paired by seed
        ys, es = [], []
        for c in here:
            m, e = paired_ratio(by_c[c], by_c[1], "decision")
            ys.append(m)
            es.append(e)
            if 0 < c <= loe_rounds(n, t):
                up_to_r.append(m)
        axes[1].errorbar(xs, ys, yerr=es, marker=marker, linestyle=ls, color=COLORS[ratio], capsize=2, label=label)
        # (c) bytes per honest node
        axes[2].plot(xs, [mean_of(c, "bytes") / 1e6 for c in here], marker=marker, linestyle=ls,
                     color=COLORS[ratio], label=label)
        if 0 in by_c and widest in by_c:
            seq_rounds.append(mean_of(0, "decision") / mean_of(widest, "decision"))
            seq_bytes.append(mean_of(widest, "bytes") / mean_of(0, "bytes"))
    ticks = [c for c in spacings if c == 0 or c & (c - 1) == 0]
    for ax in axes:
        ax.set_xscale("log", base=2)
        ax.set_xticks([position[c] for c in ticks])
        ax.set_xticklabels([str(c) if c else "seq." for c in ticks])
        ax.set_xlabel("view spacing c (rounds between view starts)")
        for ratio in sorted({t / n for _, n, t in cells}):
            ax.axvline(loe_rounds(1000, int(1000 * ratio)), color=COLORS[ratio], linestyle=":", linewidth=1)
    axes[0].set_ylabel("decision round (mean, 95% CI)")
    axes[0].set_yscale("log")
    axes[0].set_title("Decision round; dotted: c = R")
    axes[1].set_ylabel("decision round relative to c = 1 (paired, 95% CI)")
    axes[1].set_title("Cost of the spacing in rounds")
    axes[1].axhline(1, color="gray", linewidth=0.8)
    axes[2].set_ylabel("MB sent per honest node (mean)")
    axes[2].set_yscale("log")
    axes[2].set_title("Bytes; views started = latency / c")
    ref = [c for c in spacings if c]
    top = max(float(r["bytes"]) for r in spacing_runs) / 1e6
    axes[2].plot(ref, [top / c for c in ref], color="gray", linewidth=0.8, linestyle="-.", label="1/c")
    handles, labels = axes[2].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, fontsize=7.5, frameon=False, bbox_to_anchor=(0.5, -0.2))
    failed = sum(1 for r in spacing_runs if r["failed"])
    sizes = sorted({n for _, n, _ in cells})
    fig.suptitle(f"View spacing c at n = {' and '.join(str(n) for n in sizes)}: rounds within "
                 f"{100 * (max(up_to_r) - 1):.0f}% of c = 1 up to c = R, bytes fall like 1/c until the views no longer overlap; "
                 f"sequential views cost {min(seq_rounds):.1f}-{max(seq_rounds):.1f}x the rounds of c = {widest} for "
                 f"{min(seq_bytes):.1f}-{max(seq_bytes):.1f}x fewer bytes ({len(spacing_runs):,} runs, "
                 f"{'every check passed' if failed == 0 else f'{failed} runs with a failed check'})",
                 y=1.02, fontsize=9.5)
    save(fig, "spacing")


# 9. The input size: bytes are a line in L_in, and the comparison with n parallel WXSD turns on it.
KIB = 1024


def size_text(x):
    if x >= 1024 * KIB:
        return f"{x / (1024 * KIB):.3g} MiB"
    return f"{x / KIB:.3g} KiB" if x >= KIB else f"{x:.0f} B"


def lin_seeds():
    """(attack, variant, n, t) -> seed -> {input size: bytes a node sends}, from the input-size
    campaign and, at 1 KiB, the run of the same cell and seed in the scaling campaign."""
    at_kib = {(r["experiment"], int(r["n"]), int(r["t"]), r["seed"]): float(r["bytes"]) for r in scale_runs
              if int(r.get("input_bytes") or KIB) == KIB}
    seeds = defaultdict(lambda: defaultdict(dict))
    for r in lin_runs:
        m = re.fullmatch(r"(chaos|mixed)-(.+)-l\d+k?", r["experiment"])
        if not m or m.group(2) not in VARIANTS:
            continue
        n, t = int(r["n"]), int(r["t"])
        kib = at_kib.get((f"{m.group(1)}-{m.group(2)}", n, t, r["seed"]))
        if kib is None:
            continue
        by_size = seeds[(m.group(1), m.group(2), n, t)][r["seed"]]
        by_size[int(r["input_bytes"])] = float(r["bytes"])
        by_size[KIB] = kib
    return seeds


def lin_line(by_seed, need=()):
    """Mean over the seeds of the line bytes = A + B L_in through a seed's smallest size and
    1 KiB, with the mean bytes at each size of `need`; the seeds are those that ran every size."""
    rows = [sizes for sizes in by_seed.values() if min(sizes) < KIB and all(x in sizes for x in need)]
    if not rows:
        return None
    slopes = [(sizes[KIB] - sizes[min(sizes)]) / (KIB - min(sizes)) for sizes in rows]
    A = sum(sizes[KIB] - b * KIB for sizes, b in zip(rows, slopes)) / len(rows)
    B = sum(slopes) / len(rows)
    points = {x: sum(sizes[x] for sizes in rows) / len(rows) for x in need}
    return A, B, points, len(rows)


def crossover(line, base):
    """The input size below which `line` is under `base`, or None when there is none."""
    (A, B), (A0, B0) = line[:2], base[:2]
    return (A0 - A) / (B - B0) if B > B0 and A0 > A else None


def figure_lin():
    if not lin_runs:
        print("no input-size runs")
        return
    seeds = lin_seeds()
    attack = "chaos"
    ratios = [(0.5, "t = n/2"), (0.75, "t = 3n/4")]
    sizes = sorted({n for a, _, n, _ in seeds if a == attack})
    shown = max(n for (a, _, n, _), by_seed in seeds.items() if a == attack
                and any(max(by_size) > KIB for by_size in by_seed.values()))
    measured = sorted({x for (a, _, n, _), by_seed in seeds.items() if a == attack and n == shown
                       for by_size in by_seed.values() for x in by_size})
    fig, axes = plt.subplots(len(ratios), 3, figsize=(13, 7.4))
    copies = defaultdict(list)       # variant -> B / n^2 over the cells drawn
    limits = defaultdict(list)       # variant -> crossover / n^2
    for row, (ratio, rlabel) in zip(axes, ratios):
        # (a) bytes against the input size at one n, on the seeds that ran every size
        ax = row[0]
        t = int(shown * ratio)
        xs = [2 ** (k / 4) for k in range(4 * 4, 4 * 22 + 1)]
        count = 0
        for variant in VARIANTS:
            line = lin_line(seeds[(attack, variant, shown, t)], measured)
            if line is None:
                continue
            A, B, points, count = line
            style = variant_style(variant)
            ax.plot(xs, [(A + B * x) / 1e6 for x in xs], color=style["color"], linestyle=style.get("linestyle", "-"),
                    linewidth=style["linewidth"])
            ax.plot(list(points), [y / 1e6 for y in points.values()], linestyle="none",
                    **{k: v for k, v in style.items() if k not in ("linestyle", "linewidth")})
        ax.set_xscale("log", base=2)
        ax.set_yscale("log")
        ticks = [32, KIB, 32 * KIB, 1024 * KIB]
        ax.set_xticks(ticks)
        ax.set_xticklabels([size_text(x) for x in ticks])
        ax.set_xlabel("input size L_in")
        ax.set_ylabel("MB sent per honest node")
        ax.set_title(f"n = {shown}, {rlabel}: lines through {size_text(measured[0])} and 1 KiB, "
                     f"markers measured ({count} seeds)", fontsize=9.5)
        # (b) copies of an input a node sends, over n^2
        ax = row[1]
        for variant in VARIANTS:
            pts = []
            for n in sizes:
                line = lin_line(seeds[(attack, variant, n, int(n * ratio))])
                if line:
                    pts.append((n, line[1] / n ** 2))
            if pts:
                ax.plot([n for n, _ in pts], [y for _, y in pts], label=VARIANTS[variant][0], **variant_style(variant))
                copies[variant] += [y for _, y in pts]
        ax.set_xscale("log", base=2)
        ax.set_yscale("log")
        ax.set_xticks(sizes)
        ax.set_xticklabels([str(n) for n in sizes])
        yticks = [1, 2, 5, 10, 20, 50, 100]
        ax.set_yticks(yticks)
        ax.set_yticklabels([str(y) for y in yticks])
        ax.minorticks_off()
        ax.set_ylim(1, 100)
        ax.set_xlabel("n")
        ax.set_ylabel("copies of an input a node sends / n^2")
        ax.set_title(f"{rlabel}: the slope B of the lines, over n^2", fontsize=9.5)
        # (c) the input size below which a variant sends fewer bytes than n parallel WXSD
        ax = row[2]
        for variant in [v for v in VARIANTS if v != "par"]:
            pts = []
            for n in sizes:
                line = lin_line(seeds[(attack, variant, n, int(n * ratio))])
                base_n = lin_line(seeds[(attack, "par", n, int(n * ratio))])
                limit = crossover(line, base_n) if line and base_n else None
                if limit:
                    pts.append((n, limit))
            if pts:
                ax.plot([n for n, _ in pts], [y for _, y in pts], **variant_style(variant))
                limits[variant] += [y / n ** 2 for n, y in pts]
        ax.plot(sizes, [n ** 2 for n in sizes], color="gray", linewidth=0.8, linestyle="-.", label="n^2 bytes")
        ax.set_xscale("log", base=2)
        ax.set_yscale("log", base=2)
        ax.set_xticks(sizes)
        ax.set_xticklabels([str(n) for n in sizes])
        yticks = [2 ** k for k in range(8, 21, 3)]
        ax.set_yticks(yticks)
        ax.set_yticklabels([size_text(y) for y in yticks])
        ax.set_xlabel("n")
        ax.set_ylabel("input size")
        ax.set_title(f"{rlabel}: the compiler sends fewer bytes below this size", fontsize=9.5)
        ax.legend(fontsize=7, loc="lower right")
    handles, labels = axes[0][1].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=len(labels), fontsize=8.5, frameon=False,
               bbox_to_anchor=(0.5, -0.035))

    def span(values, digits=1):
        low, high = min(values), max(values)
        same = round(low, digits) == round(high, digits)
        return f"{low:.{digits}f}" if same else f"{low:.{digits}f} to {high:.{digits}f}"

    fig.suptitle(f"Input size, WXSD attack, n = {sizes[0]} to {sizes[-1]}: a node sends {span(copies['par'])} n^2 copies "
                 f"of an input with n parallel WXSD, {span(copies['ic'], 0)} n^2 with the pipelined compiler and "
                 f"{span(copies['ic-seq-share'])} n^2 with sequential views and shared disclosures;\n"
                 f"the compiler sends fewer bytes below {span(limits['ic'])} n^2 bytes (pipelined) "
                 f"or {span(limits['ic-seq-share'], 0)} n^2 bytes (sequential, shared), "
                 f"since its gain is in the bytes that do not depend on the inputs",
                 y=1.0, fontsize=10)
    fig.tight_layout(rect=(0, 0.01, 1, 0.96))
    save(fig, "input_size")


# 10. n parallel WXSD with one election against the compiler and the independent baseline: decision rounds
# and bytes against n, with the mean T (1/p + 2/3) expected under the WXSD attack.
def figure_election():
    if not election_claims:
        print("no election/claims.csv")
        return
    sizes = sorted({int(r["n"]) for r in election_claims})
    constructions = [
        ("compiler", lambda a, n, t: compiler_cell(a, n, t), dict(marker="o", linestyle="-")),
        ("n parallel WXSD, independent elections",
         lambda a, n, t: cell(scale_claims, f"{a}-par", n, t), dict(marker="s", linestyle="--")),
        ("n parallel WXSD, one election",
         lambda a, n, t: cell(election_claims, f"{a}-par-shared", n, t),
         dict(marker="^", linestyle=":", markerfacecolor="white")),
    ]
    fig, axes = plt.subplots(2, 2, figsize=(9.5, 7.6), sharex=True)
    at = {}
    handles = {}
    for col, attack in enumerate(["chaos", "mixed"]):
        for ratio, rlabel in [(0.5, "t = n/2"), (0.75, "t = 3n/4")]:
            for name, get, style in constructions:
                xs, ys, es, mbs = [], [], [], []
                for n in sizes:
                    r = get(attack, n, int(n * ratio))
                    if r is None:
                        continue
                    xs.append(n)
                    ys.append(float(r["decision_mean"]))
                    es.append(ci(r["decision_sd"], r["runs"]))
                    mbs.append(float(r["bytes_mean"]) / 1e6)
                    at[(attack, ratio, name, n)] = (ys[-1], mbs[-1])
                if not xs:
                    continue
                kw = dict(color=COLORS[ratio], linewidth=1.6, markersize=6.5, label=f"{name}, {rlabel}", **style)
                axes[0][col].errorbar(xs, ys, yerr=es, capsize=3, **kw)
                line, = axes[1][col].plot(xs, mbs, **kw)
                handles.setdefault(kw["label"], line)
            if attack == "chaos":
                n = sizes[0]
                t = int(n * ratio)
                T = 3 * (-(-2 * n // (n - t)) + 1)
                expected = T * (n / (n - t) + 2 / 3)
                label = f"one election, expected mean T (1/p + 2/3) = {expected:.0f}, {rlabel}"
                handles.setdefault(label, axes[0][col].axhline(expected, color=COLORS[ratio], linewidth=0.8,
                                                               alpha=0.5, label=label))
        axes[0][col].set_title("WXSD attack" if attack == "chaos" else "mixed attack")
        axes[0][col].set_ylabel("decision round (mean, 95% CI)")
        axes[0][col].set_ylim(bottom=0)
        axes[1][col].set_yscale("log")
        axes[1][col].set_ylabel("MB sent per honest node")
        axes[1][col].set_xlabel("n")
        for ax in (axes[0][col], axes[1][col]):
            ax.set_xscale("log", base=2)
            ax.set_xlim(sizes[0] / 1.4, sizes[-1] * 1.4)
            ax.set_xticks(sizes)
            ax.set_xticklabels([str(n) for n in sizes])
    fig.legend(list(handles.values()), list(handles.keys()), ncol=2, loc="lower center", fontsize=7)
    shared = [n for (a, ratio, name, n) in at if a == "chaos" and ratio == 0.75 and name.endswith("one election")]
    comp = None
    if shared:
        big = max(shared)
        one = at[("chaos", 0.75, "n parallel WXSD, one election", big)]
        comp = at.get(("chaos", 0.75, "compiler", big))
    if comp is not None:
        title = (f"n parallel WXSD with one election, WXSD attack, n = {big}, t = 3n/4: {one[0]:.0f} rounds against "
                 f"{comp[0]:.0f} for the compiler, at {one[1] / comp[1]:.1f} times its bytes")
    else:
        title = f"n parallel WXSD with one election, n = {sizes[0]} to {sizes[-1]}"
    fig.suptitle(title, y=1.0, fontsize=10)
    fig.tight_layout(rect=(0, 0.12, 1, 0.97))
    save(fig, "election")


figure_latency()
figure_bytes()
figure_bounds()
figure_tails()
figure_chain()
figure_attacks()
figure_sweep()
figure_spacing()
figure_lin()
figure_election()
