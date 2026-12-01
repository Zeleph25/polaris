#!/usr/bin/env python3
"""The compiler against n parallel WXSD, cell by cell, from the runs of
eval/crossover.py.

    eval/crossover_report.py eval/results/crossover [--plot]
    eval/crossover_report.py path/to/crossover.csv --plot

For every attack, compiler variant, n and t: the mean decision round and
bytes sent per honest node of the compiler and of n parallel WXSD, the
ratio parallel / compiler with a 95% bootstrap interval (above 1: the
compiler is cheaper), the compiler's failed views and the split of its
bytes between the deciding view, the other views and the run level (the
round 0 disclosures and, when shared, disclosures and accusations). A run
is lost when it timed out or stalled; a simulator run whose honest outputs
differ counts as a run and makes the cell's agreement NO. Writes
crossover.csv and crossover.md in the results directory and, with --plot
and matplotlib, crossover.png: the ratios against t/n, one line per n and
variant. Given a crossover.csv instead of a directory, it only draws the
plot, next to the CSV: a machine without matplotlib can run the campaign
and the table, and another draw the figure from the CSV alone.
"""

import argparse
import csv
import json
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aggregate  # noqa: E402

BASELINE = "par"


def load(root):
    """(attack, construction, n, t) -> the completed runs, and the count of
    runs that timed out or failed."""
    runs = defaultdict(list)
    lost = defaultdict(int)
    for f in sorted(root.glob("*/n*-t*/rep*/run.json")):
        meta = json.loads(f.read_text())
        attack, construction = meta["experiment"].split("-", 1)
        key = (attack, construction, meta["n"], meta["t"])
        r = aggregate.read_run(f.parent)
        if r is None:
            lost[key] += 1
        else:
            runs[key].append(r)
    return runs, lost


def ratio_ci(base, other, rng, draws=2000):
    """mean(base) / mean(other) and a 95% percentile bootstrap interval."""
    point = statistics.mean(base) / statistics.mean(other)
    stats = []
    for _ in range(draws):
        b = [rng.choice(base) for _ in base]
        o = [rng.choice(other) for _ in other]
        stats.append(statistics.mean(b) / statistics.mean(o))
    stats.sort()
    return point, stats[int(0.025 * draws)], stats[int(0.975 * draws) - 1]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results")
    ap.add_argument("--plot", action="store_true")
    args = ap.parse_args()
    root = Path(args.results)
    if root.suffix == ".csv":
        plot(read_csv(root), root.parent)
        return
    runs, lost = load(root)
    rng = random.Random(1)

    rows = []
    for (attack, construction, n, t), ic in sorted(runs.items()):
        if construction == BASELINE:
            continue
        par = runs.get((attack, BASELINE, n, t), [])
        row = {
            "attack": attack, "construction": construction, "n": n, "t": t, "t_over_n": round(t / n, 3),
            "runs": len(ic), "lost": lost[(attack, construction, n, t)],
            "par_runs": len(par), "par_lost": lost[(attack, BASELINE, n, t)],
            "agreement": all(r["agreement"] for r in ic + par),
            "validity": all(r["validity"] is not False for r in ic + par),
            "rounds": statistics.mean(r["decision_round"] for r in ic),
            "bytes": statistics.mean(r["bytes_sent"] for r in ic),
            "views_failed": statistics.mean(r["views_failed"] or 0 for r in ic),
        }
        for key in ("deciding_view", "other_views", "run_level"):
            row[f"share_{key}"] = statistics.mean((r[f"bytes_{key}"] or 0) / r["bytes_sent"] for r in ic)
        if par:
            row["par_rounds"] = statistics.mean(r["decision_round"] for r in par)
            row["par_bytes"] = statistics.mean(r["bytes_sent"] for r in par)
            for key in ("rounds", "bytes"):
                src = "decision_round" if key == "rounds" else "bytes_sent"
                p, lo, hi = ratio_ci([r[src] for r in par], [r[src] for r in ic], rng)
                row[f"ratio_{key}"], row[f"ratio_{key}_lo"], row[f"ratio_{key}_hi"] = p, lo, hi
        rows.append(row)

    fields = ["attack", "construction", "n", "t", "t_over_n", "runs", "lost", "par_runs", "par_lost",
              "agreement", "validity", "rounds", "par_rounds", "ratio_rounds", "ratio_rounds_lo", "ratio_rounds_hi",
              "bytes", "par_bytes", "ratio_bytes", "ratio_bytes_lo", "ratio_bytes_hi",
              "views_failed", "share_deciding_view", "share_other_views", "share_run_level"]
    with open(root / "crossover.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, restval="")
        w.writeheader()
        w.writerows(rows)

    def ratio(row, key):
        if f"ratio_{key}" not in row:
            return "no baseline"
        return f"{row[f'ratio_{key}']:.2f} [{row[f'ratio_{key}_lo']:.2f}, {row[f'ratio_{key}_hi']:.2f}]"

    lines = ["| attack | compiler | n | t | runs (lost) | baseline runs (lost) | agree, valid | "
             "rounds: compiler / baseline | ratio rounds | MB: compiler / baseline | ratio bytes | "
             "failed views | bytes: deciding view / other views / run level |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        par_rounds = f"{r['par_rounds']:.1f}" if "par_rounds" in r else "-"
        par_mb = f"{r['par_bytes'] / 1e6:.2f}" if "par_bytes" in r else "-"
        lines.append(
            f"| {r['attack']} | {r['construction']} | {r['n']} | {r['t']} | {r['runs']} ({r['lost']}) | "
            f"{r['par_runs']} ({r['par_lost']}) | {'yes' if r['agreement'] and r['validity'] else 'NO'} | "
            f"{r['rounds']:.1f} / {par_rounds} | {ratio(r, 'rounds')} | {r['bytes'] / 1e6:.2f} / {par_mb} | "
            f"{ratio(r, 'bytes')} | {r['views_failed']:.1f} | {100 * r['share_deciding_view']:.0f}% / "
            f"{100 * r['share_other_views']:.0f}% / {100 * r['share_run_level']:.0f}% |")
    (root / "crossover.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))

    if args.plot:
        plot(rows, root)


def read_csv(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            row = {}
            for k, v in r.items():
                if v == "":
                    continue
                try:
                    row[k] = int(v)
                except ValueError:
                    try:
                        row[k] = float(v)
                    except ValueError:
                        row[k] = v
            rows.append(row)
    return rows


def plot(rows, root):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; no plot")
        return
    attacks = sorted({r["attack"] for r in rows})
    styles = {"ic": "-", "ic-share": "--", "ic-seq": ":", "ic-seq-share": "-."}
    colors = {16: "#4e79a7", 32: "#f28e2b", 64: "#59a14f"}
    fig, axes = plt.subplots(2, len(attacks), figsize=(5.5 * len(attacks), 7), squeeze=False, sharex=True)
    for col, attack in enumerate(attacks):
        for row_i, key in enumerate(("rounds", "bytes")):
            ax = axes[row_i][col]
            for construction in sorted({r["construction"] for r in rows if r["attack"] == attack}):
                for n in sorted({r["n"] for r in rows}):
                    pts = sorted((r["t_over_n"], r[f"ratio_{key}"], r[f"ratio_{key}_lo"], r[f"ratio_{key}_hi"])
                                 for r in rows if r["attack"] == attack and r["construction"] == construction
                                 and r["n"] == n and f"ratio_{key}" in r)
                    if not pts:
                        continue
                    xs = [p[0] for p in pts]
                    ys = [p[1] for p in pts]
                    err = [[p[1] - p[2] for p in pts], [p[3] - p[1] for p in pts]]
                    ax.errorbar(xs, ys, yerr=err, color=colors.get(n, "gray"),
                                linestyle=styles.get(construction, "-"), marker="o", capsize=3,
                                label=f"n = {n}, {construction}")
            ax.axhline(1, color="black", linewidth=0.8)
            ax.set_yscale("log")
            ax.set_title(f"{attack}: {key}, n parallel / compiler")
            ax.set_xlabel("t / n")
            ax.grid(True, alpha=0.3)
        axes[0][col].legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(root / "crossover.png", dpi=150)
    print(f"plot written to {root / 'crossover.png'}")


if __name__ == "__main__":
    main()
