#!/usr/bin/env python3
"""Checks that two polaris binaries give the same simulator results.

    eval/compare_sims.py --old path/to/old/polaris --new target/release/polaris \\
        [--out /tmp/compare] [--new-args "--threads 3"] [--seeds 2]

Runs `polaris sim` with both binaries over every protocol, broadcast and
adversary at small n (the compiler and the baseline over Dolev-Strong and
WXSD, with and without aggregated votes, shared accusations, shared
disclosures, sequential views and the baseline's shared election, the
signed echo, and every adversary that applies; a cell whose options the
old binary does not have is skipped), then compares what the runs wrote:
the Byzantine set, every honest node's output and decision round, and
every record of its metrics file (rounds, messages, bytes, late messages,
the per-view tags and the sends by kind of message when both binaries
record them), apart from the signature checks and the nanoseconds spent
on them, which the simulator's memo and the copies a node sees change.
--new-args passes extra options to the new binary only, for example
--threads or --every-copy. Exits nonzero on any difference and prints the
first one of each run.

    eval/compare_sims.py --results eval/results/crossover-old eval/results/crossover

compares instead two results directories of eval/crossover.py run by two
binaries, every run of the first against the run of the same cell and
seed in the second.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

IGNORED_METRICS = {"sig_verify_ns", "sig_verifies"}
# Fields of a record that a newer binary adds: compared when both write them.
ADDED_METRICS = {"kinds"}
IGNORED_OUTPUT = {"resources", "ran_for_ms", "decided_after_ms", "worker_threads"}

IC_DS = ["--protocol", "ic", "--broadcast", "dolev-strong"]
IC_WXSD = ["--protocol", "ic", "--broadcast", "wxsd"]
PAR_DS = ["--protocol", "parallel", "--broadcast", "dolev-strong"]
PAR_WXSD = ["--protocol", "parallel", "--broadcast", "wxsd"]

# (name, arguments) per run; sizes and seeds are added to each.
CELLS = [
    ("echo-mixed", ["--protocol", "echo", "--adversary", "mixed"]),
    ("ic-ds-silent", IC_DS + ["--adversary", "silent"]),
    ("ic-ds-selective", IC_DS + ["--adversary", "selective", "--input-bytes", "1024"]),
    ("ic-ds-mixed", IC_DS + ["--adversary", "mixed"]),
    ("ic-ds-chaos", IC_DS + ["--adversary", "ds-chaos", "--input-bytes", "1024"]),
    ("ic-ds-chaos-share-acc", IC_DS + ["--adversary", "ds-chaos", "--share-accusations"]),
    ("ic-ds-mixed-share-disc", IC_DS + ["--adversary", "mixed", "--share-disclosures", "--input-bytes", "1024"]),
    ("ic-ds-mixed-seq", IC_DS + ["--adversary", "mixed", "--view-spacing", "0"]),
    ("ic-wxsd-silent", IC_WXSD + ["--adversary", "silent"]),
    ("ic-wxsd-mixed", IC_WXSD + ["--adversary", "mixed", "--input-bytes", "1024"]),
    ("ic-wxsd-mixed-agg", IC_WXSD + ["--adversary", "mixed", "--aggregate-votes"]),
    ("ic-wxsd-chaos", IC_WXSD + ["--adversary", "wxsd-chaos", "--input-bytes", "1024"]),
    ("ic-wxsd-chaos-agg", IC_WXSD + ["--adversary", "wxsd-chaos", "--aggregate-votes", "--input-bytes", "1024"]),
    ("ic-wxsd-chaos-agg-seq-share", IC_WXSD + ["--adversary", "wxsd-chaos", "--aggregate-votes",
                                              "--view-spacing", "0", "--share-disclosures", "--input-bytes", "1024"]),
    ("ic-wxsd-chaos-agg-share-acc", IC_WXSD + ["--adversary", "wxsd-chaos", "--aggregate-votes",
                                              "--share-accusations", "--view-spacing", "0"]),
    ("ic-wxsd-mixed-share-both", IC_WXSD + ["--adversary", "mixed", "--share-accusations", "--share-disclosures"]),
    ("par-ds-mixed", PAR_DS + ["--adversary", "mixed"]),
    ("par-ds-chaos", PAR_DS + ["--adversary", "ds-chaos", "--input-bytes", "1024"]),
    ("par-wxsd-mixed", PAR_WXSD + ["--adversary", "mixed", "--input-bytes", "1024"]),
    ("par-wxsd-chaos", PAR_WXSD + ["--adversary", "wxsd-chaos"]),
    ("par-wxsd-chaos-agg", PAR_WXSD + ["--adversary", "wxsd-chaos", "--aggregate-votes", "--input-bytes", "1024"]),
    ("par-wxsd-chaos-agg-shared", PAR_WXSD + ["--adversary", "wxsd-chaos", "--aggregate-votes", "--shared-election",
                                              "--input-bytes", "1024"]),
    ("par-wxsd-mixed-shared", PAR_WXSD + ["--adversary", "mixed", "--shared-election"]),
]

SIZES = [(6, 3), (8, 4), (8, 6)]


def run(binary, args, extra, n, t, seed, out):
    out.mkdir(parents=True, exist_ok=True)
    cmd = [str(binary), "sim", *args, "--n", str(n), "--t", str(t), "--seed", str(seed),
           "--max-rounds", "2000", "--out", str(out), *extra]
    with open(out / "sim.log", "w") as log:
        code = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT).returncode
    return code


def metrics(path):
    records = []
    for line in path.read_text().splitlines():
        r = json.loads(line)
        for k in IGNORED_METRICS:
            r.pop(k, None)
        records.append(r)
    return records


def output(path):
    o = json.loads(path.read_text())
    for k in IGNORED_OUTPUT:
        o.pop(k, None)
    return o


def compare(old, new):
    """The first difference between two run directories, or None; a
    message of at most a few hundred characters."""
    diff = first_difference(old, new)
    return diff if diff is None or len(diff) <= 400 else diff[:400] + "..."


def first_difference(old, new):
    old_files = sorted(p.name for p in old.iterdir() if p.name != "sim.log")
    new_files = sorted(p.name for p in new.iterdir() if p.name != "sim.log")
    if old_files != new_files:
        return f"files differ: {old_files} / {new_files}"
    for name in old_files:
        a, b = old / name, new / name
        if name.endswith(".metrics.jsonl"):
            ra, rb = metrics(a), metrics(b)
            for x, y in zip(ra, rb):
                for k in ADDED_METRICS:
                    if (k in x) != (k in y):
                        x.pop(k, None)
                        y.pop(k, None)
            if ra != rb:
                for i, (x, y) in enumerate(zip(ra, rb)):
                    if x != y:
                        return f"{name} record {i}: {x} / {y}"
                return f"{name}: {len(ra)} / {len(rb)} records"
        elif name.endswith(".output.json"):
            if output(a) != output(b):
                return f"{name}: {output(a)} / {output(b)}"
        elif a.read_bytes() != b.read_bytes():
            return f"{name} differs"
    return None


def compare_results(old_root, new_root):
    """Every run under `old_root` against the same run under `new_root`."""
    runs = failures = 0
    for old in sorted(old_root.glob("*/n*-t*/rep*/runs")):
        rel = old.relative_to(old_root)
        new = new_root / rel
        runs += 1
        if not new.is_dir():
            failures += 1
            print(f"MISSING {rel}", flush=True)
            continue
        diff = compare(old, new)
        if diff:
            failures += 1
            print(f"DIFF {rel}: {diff}", flush=True)
    print(f"{runs} runs, {failures} with differences")
    sys.exit(1 if failures else 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--old", help="the reference binary")
    ap.add_argument("--new", help="the binary under test")
    ap.add_argument("--out", default="/tmp/polaris-compare")
    ap.add_argument("--old-args", default="", help="extra options for the old binary")
    ap.add_argument("--new-args", default="", help="extra options for the new binary")
    ap.add_argument("--seeds", type=int, default=2)
    ap.add_argument("--only", help="run only the cells whose name contains this")
    ap.add_argument("--results", nargs=2, metavar=("OLD", "NEW"),
                    help="compare two results directories of crossover.py instead")
    args = ap.parse_args()
    if args.results:
        compare_results(Path(args.results[0]), Path(args.results[1]))
    if not (args.old and args.new):
        ap.error("--old and --new are required without --results")
    out = Path(args.out)
    old_extra, new_extra = args.old_args.split(), args.new_args.split()

    known = subprocess.run([args.old, "sim", "--help"], capture_output=True, text=True).stdout
    runs = failures = 0
    for name, cell in CELLS:
        if args.only and args.only not in name:
            continue
        unknown = [a for a in cell if a.startswith("--") and a not in known]
        if unknown:
            print(f"skip {name}: the old binary has no {' '.join(unknown)}", flush=True)
            continue
        for n, t in SIZES:
            for seed in range(1, args.seeds + 1):
                d = out / name / f"n{n}-t{t}" / f"seed{seed}"
                code_old = run(args.old, cell, old_extra, n, t, seed, d / "old")
                code_new = run(args.new, cell, new_extra, n, t, seed, d / "new")
                runs += 1
                if code_old != code_new:
                    failures += 1
                    print(f"DIFF {name} n={n} t={t} seed={seed}: exit codes {code_old} / {code_new}", flush=True)
                    continue
                diff = compare(d / "old", d / "new")
                if diff:
                    failures += 1
                    print(f"DIFF {name} n={n} t={t} seed={seed}: {diff}", flush=True)
                else:
                    print(f"same {name} n={n} t={t} seed={seed} (exit {code_old})", flush=True)
    print(f"{runs} runs, {failures} with differences")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
