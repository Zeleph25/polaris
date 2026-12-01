#!/usr/bin/env python3
"""Aggregates the runs under a results directory into one table and plots.

    eval/aggregate.py eval/results [--plots]

Each run directory holds the cluster files and a runs/ subdirectory with
the nodes' metrics, transcript and output files.

Per run: the largest decision round over the nodes, the longest time to
decision, the mean bytes and messages sent and received per node (under
attack, what an honest node receives is what it has to process), the mean
signature
verification time, CPU time and peak memory per node, whether every
node decided the same output and whether every honest node's entry is its
input. For the compiler, also the views started, the views that failed
(their broadcast delivered bottom or an invalid vector) and each node's
bytes split into the deciding view, the other views and the run level
(the round 0 disclosures and, when shared, disclosures and accusations).
Time, CPU and memory come from network runs only: the simulator runs
every node in one process, so it has no per-node value for them, and
their cells are empty for its rows. Simulator runs report the honest
nodes only. Per experiment and size: mean and standard deviation over the
repetitions, the worker threads the nodes' runtimes had and the round
length (both empty for simulator runs, a range if they differ). Writes
summary.csv and summary.md next to the runs and, with --plots and
matplotlib, one PNG per metric.

A run without the outputs of every node is skipped and counted: as a
timeout if its run.json says so, as a failure otherwise (a simulator run
stalled at max_rounds, a crashed node). A simulator run whose honest
outputs differ exits with an error but writes every file; it is read like
any other run and shows as agreement NO.
"""

import argparse
import csv
import functools
import json
import statistics
from collections import defaultdict
from pathlib import Path

METRICS = [
    ("decision_round", "decision round (max over nodes)"),
    ("decided_after_ms", "time to decision, ms (max over nodes)"),
    ("bytes_sent", "bytes sent per node (mean)"),
    ("msgs_sent", "messages sent per node (mean)"),
    ("bytes_recv", "bytes received per node (mean)"),
    ("msgs_recv", "messages received per node (mean)"),
    ("sig_verifies", "signatures verified per node (mean)"),
    ("sig_verify_ms", "signature verification per node, ms (mean)"),
    ("cpu_ms", "CPU time per node, ms (mean)"),
    ("max_rss_mb", "peak memory per node, MB (mean)"),
    ("late_msgs", "late messages (sum over nodes)"),
    ("views_started", "views started per node (mean)"),
    ("views_failed", "views failed per node (mean)"),
    ("bytes_deciding_view", "bytes in the deciding view per node (mean)"),
    ("bytes_other_views", "bytes in the other views per node (mean)"),
    ("bytes_run_level", "bytes at the run level per node (mean)"),
]

FAILED = ("bottom", "invalid")


@functools.lru_cache(maxsize=None)
def ic_input(node, size):
    """Node `node`'s input, as `ic_input` in src/local.rs builds it."""
    v = f"input-of-{node}:".encode()
    if size == 0:
        return v[:-1]
    v = v[:size]
    mask = (1 << 64) - 1
    x = 0x9E3779B97F4A7C15 ^ ((node * 0x2545F4914F6CDD1D) & mask)
    while len(v) < size:
        x ^= (x << 13) & mask
        x ^= x >> 7
        x ^= (x << 17) & mask
        v += bytes([x >> 56])
    return v


def valid(output, honest, size):
    """Whether every honest node's entry of a decided vector is its input."""
    values = output.get("values") if isinstance(output, dict) else None
    if values is None:
        return None
    return all(values[j] == ic_input(j, size).hex() for j in honest)


def view_costs(summary):
    """Views started, views failed, and the node's bytes in the deciding
    view, in the other views and at the run level (sends that belong to no
    view: the round 0 disclosures and, when shared, disclosures and
    accusations), from its per-view records; None for a protocol without
    views."""
    tags = summary.get("tags")
    if not tags:
        return None, None, None, None, None
    started = sum(1 for t in tags if t.get("started") is not None)
    failed = sum(1 for t in tags if t.get("outcome") in FAILED)
    deciding = sum(t["bytes_sent"] for t in tags if t.get("outcome") == "decided")
    other = sum(t["bytes_sent"] for t in tags if t.get("outcome") != "decided")
    return started, failed, deciding, other, summary["bytes_sent"] - deciding - other


def read_run(d):
    """One run's metrics, or None for a run without every node's output.
    A simulator run exits with an error when the honest outputs differ,
    after writing every file: it is read, and its disagreement reported."""
    meta = json.loads((d / "run.json").read_text())
    net = meta.get("mode", "net") == "net"
    if meta.get("status") == "timeout" or (net and not meta["ok"]):
        return None
    rows = []
    outputs = set()
    workers = set()
    runs = d / "runs"
    byz_file = runs / "byzantine.json"
    byzantine = set(json.loads(byz_file.read_text())["byzantine"]) if byz_file.exists() else set()
    n = meta["n"]
    honest = [j for j in range(n) if j not in byzantine]
    validity = set()
    for f in sorted(runs.glob("node-*.metrics.jsonl")):
        node = int(f.stem.split("-")[1].split(".")[0])
        summary = next(json.loads(l) for l in f.read_text().splitlines() if '"summary"' in l)
        out = json.loads((runs / f"node-{node}.output.json").read_text())
        outputs.add(json.dumps(out["output"], sort_keys=True))
        validity.add(valid(out["output"], honest, meta.get("input_bytes", 0)))
        started, failed, deciding, other, run_level = view_costs(summary)
        if out.get("worker_threads") is not None:
            workers.add(out["worker_threads"])
        res = out.get("resources", {})
        rows.append({
            "decision_round": summary["decision_round"],
            "decided_after_ms": out.get("decided_after_ms") if net else None,
            "bytes_sent": summary["bytes_sent"],
            "msgs_sent": summary["msgs_sent"],
            "bytes_recv": summary.get("bytes_recv"),
            "msgs_recv": summary.get("msgs_recv"),
            "sig_verifies": summary["sig_verifies"],
            "sig_verify_ms": summary["sig_verify_ns"] / 1e6,
            "cpu_ms": res.get("cpu_user_ms", 0) + res.get("cpu_sys_ms", 0) if net else None,
            "max_rss_mb": res.get("max_rss_kb", 0) / 1024 if net else None,
            "late_msgs": summary["late_msgs"],
            "views_started": started,
            "views_failed": failed,
            "bytes_deciding_view": deciding,
            "bytes_other_views": other,
            "bytes_run_level": run_level,
        })
    if not rows or any(r["decision_round"] is None for r in rows):
        return None
    if len(outputs) > 1:
        print(f"honest outputs differ in {d}")
    return {
        **meta,
        "nodes": len(rows),
        "agreement": len(outputs) == 1,
        "validity": None if None in validity else all(validity),
        "worker_threads": workers,
        "decision_round": max(r["decision_round"] for r in rows),
        "decided_after_ms": max(r["decided_after_ms"] or 0 for r in rows) if net else None,
        "bytes_sent": statistics.mean(r["bytes_sent"] for r in rows),
        "msgs_sent": statistics.mean(r["msgs_sent"] for r in rows),
        "bytes_recv": mean_or_none(r["bytes_recv"] for r in rows),
        "msgs_recv": mean_or_none(r["msgs_recv"] for r in rows),
        "sig_verifies": statistics.mean(r["sig_verifies"] for r in rows),
        "sig_verify_ms": statistics.mean(r["sig_verify_ms"] for r in rows),
        "cpu_ms": statistics.mean(r["cpu_ms"] for r in rows) if net else None,
        "max_rss_mb": statistics.mean(r["max_rss_mb"] for r in rows) if net else None,
        "late_msgs": sum(r["late_msgs"] for r in rows),
        "views_started": mean_or_none(r["views_started"] for r in rows),
        "views_failed": mean_or_none(r["views_failed"] for r in rows),
        "bytes_deciding_view": mean_or_none(r["bytes_deciding_view"] for r in rows),
        "bytes_other_views": mean_or_none(r["bytes_other_views"] for r in rows),
        "bytes_run_level": mean_or_none(r["bytes_run_level"] for r in rows),
    }


def mean_or_none(values):
    """The mean, or None if a value is missing (results from before the
    field was recorded)."""
    values = list(values)
    return None if any(v is None for v in values) else statistics.mean(values)


def span(values):
    """One value, a range, or empty."""
    if not values:
        return ""
    lo, hi = min(values), max(values)
    return str(lo) if lo == hi else f"{lo}-{hi}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results")
    ap.add_argument("--plots", action="store_true")
    args = ap.parse_args()
    root = Path(args.results)

    groups = defaultdict(list)
    unfinished = defaultdict(lambda: {"timeouts": 0, "failures": 0})
    for run_json in sorted(root.glob("*/*/rep*/run.json")):
        meta = json.loads(run_json.read_text())
        key = (meta["experiment"], meta["n"], meta["t"])
        r = read_run(run_json.parent)
        if r is None:
            kind = "timeouts" if meta.get("status") == "timeout" else "failures"
            unfinished[key][kind] += 1
            print(f"skipping {kind[:-1]} {run_json.parent}")
            continue
        groups[key].append(r)
    for key in unfinished:
        groups.setdefault(key, [])

    header = ["experiment", "mode", "protocol", "broadcast", "n", "t", "input_bytes", "byzantine", "reps",
              "timeouts", "failures", "agreement", "validity", "worker_threads", "round_ms"]
    for key, _ in METRICS:
        header += [f"{key}_mean", f"{key}_std"]
    table = []
    for (exp, n, t), runs in sorted(groups.items(), key=lambda kv: kv[0]):
        if not runs:
            table.append({"experiment": exp, "mode": "", "protocol": "", "broadcast": "", "n": n, "t": t,
                          "input_bytes": "", "byzantine": "", "reps": 0, **unfinished[(exp, n, t)],
                          "agreement": "", "validity": "", "worker_threads": "", "round_ms": "",
                          **{f"{k}_{s}": "" for k, _ in METRICS for s in ("mean", "std")}})
            continue
        validity = {r["validity"] for r in runs}
        row = {
            "experiment": exp, "mode": runs[0].get("mode", "net"),
            "protocol": runs[0]["protocol"], "broadcast": runs[0]["broadcast"],
            "n": n, "t": t, "input_bytes": runs[0].get("input_bytes", 0),
            "byzantine": runs[0].get("byzantine", 0),
            "reps": len(runs), **unfinished.get((exp, n, t), {"timeouts": 0, "failures": 0}),
            "agreement": all(r["agreement"] for r in runs),
            "validity": "" if None in validity else all(validity),
            "worker_threads": span(set().union(*(r["worker_threads"] for r in runs))),
            "round_ms": span({r["round_ms"] for r in runs if r.get("round_ms") is not None}),
        }
        for key, _ in METRICS:
            vals = [r[key] for r in runs if r[key] is not None]
            row[f"{key}_mean"] = statistics.mean(vals) if vals else ""
            row[f"{key}_std"] = (statistics.stdev(vals) if len(vals) > 1 else 0.0) if vals else ""
        table.append(row)

    with open(root / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header)
        w.writeheader()
        w.writerows(table)

    lines = ["| experiment | mode | n | t | input B | byz | reps | timeouts | failures | agree | valid | workers | round ms | " + " | ".join(label for _, label in METRICS) + " |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | " + " | ".join("---" for _ in METRICS) + " |"]
    for row in table:
        yes = {True: "yes", False: "NO", "": "-"}
        cells = [row["experiment"], row["mode"] or "-", str(row["n"]), str(row["t"]), str(row["input_bytes"]),
                 str(row["byzantine"]), str(row["reps"]), str(row["timeouts"]), str(row["failures"]),
                 yes[row["agreement"]] if row["reps"] else "-", yes[row["validity"]] if row["reps"] else "-",
                 row["worker_threads"] or "-", row["round_ms"] or "-"]
        for key, _ in METRICS:
            m, s = row[f"{key}_mean"], row[f"{key}_std"]
            cells.append("-" if m == "" else f"{m:,.0f} +- {s:,.0f}" if s else f"{m:,.0f}")
        lines.append("| " + " | ".join(cells) + " |")
    (root / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))

    if args.plots:
        try:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
        except ImportError:
            print("matplotlib not installed; no plots")
            return
        for key, label in METRICS:
            fig, ax = plt.subplots(figsize=(6, 4))
            for exp in sorted({row["experiment"] for row in table}):
                pts = sorted((row["n"], row[f"{key}_mean"], row[f"{key}_std"]) for row in table
                             if row["experiment"] == exp and row[f"{key}_mean"] != "")
                if not pts:
                    continue
                ax.errorbar([p[0] for p in pts], [p[1] for p in pts], yerr=[p[2] for p in pts], marker="o", capsize=3, label=exp)
            ax.set_xlabel("n")
            ax.set_ylabel(label)
            if key in ("bytes_sent", "msgs_sent", "bytes_recv", "msgs_recv", "cpu_ms", "max_rss_mb"):
                ax.set_yscale("log")
            ax.grid(True, alpha=0.3)
            ax.legend()
            fig.tight_layout()
            fig.savefig(root / f"{key}.png", dpi=150)
            plt.close(fig)
        print(f"plots written to {root}")


if __name__ == "__main__":
    main()
