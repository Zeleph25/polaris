#!/usr/bin/env python3
"""Runs the sim-mode experiments of a matrix many at a time, for long
campaigns on one large machine.

    eval/crossover.py eval/crossover.toml --out eval/results/crossover [--jobs 40]
        [--tiers 1,2,3] [--pilot] [--reps N PAT=N ...] [--cells PAT ...] [--skip PAT ...]
        [--timeout-h 8] [--reserve-gb 64] [--retry-timeouts] [--dry-run]

Every run writes the same files as eval/run.py, so eval/aggregate.py and
eval/crossover_report.py read the results. On top of them, run.json
records a status: "ok", "failed" (the simulator exited with an error, for
example because an honest node was still running at max_rounds) or
"timeout" (killed after --timeout-h hours), and the run's peak memory.

Runs go in order of tier, then size, then seed: within one size every cell
gets its first seed before any cell gets its second, and a size starts
once the previous one is done. A run whose run.json
says ok or timeout is skipped, so an interrupted campaign resumes where it
stopped; --retry-failed and --retry-timeouts also rerun those.

A cell is named <experiment>/n<n>-t<t>, as its directory; --cells keeps
only the cells matching one of the shell patterns given and --skip drops
those matching one, for example --skip 'chaos-par/n64-*'. --reps sets the
number of seeds: N for every cell, PAT=N for the cells matching PAT (the
last match wins), so --reps 20 'chaos-par/n64-*=3' gives the cells of
chaos-par at n = 64 three seeds and every other cell twenty.

Memory: a run is expected to peak at 1.15 times the largest peak of the
earlier runs of its cell (0 if it has none). A run starts only if the
memory available, minus what the running runs are still expected to
take, minus its own expected peak, stays above --reserve-gb.

--pilot runs seed 0 of every cell and prints each run's time and memory,
to size --jobs and --timeout-h before the full campaign. --dry-run prints,
per cell, the runs left and their expected CPU hours and peak memory from
the earlier runs, and the hours for the campaign at --jobs, then exits.
"""

import argparse
import fnmatch
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402


def mem_available_gb():
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) / 2**20
    except OSError:
        pass
    return float("inf")


def rss_mb(pid, field):
    """VmRSS (now) or VmHWM (peak) of a process, in MB."""
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(field + ":"):
                return int(line.split()[1]) / 1024
    except OSError:
        pass
    return None


def cell(name, n, t):
    return f"{name}/n{n}-t{t}"


def jobs(matrix, defaults, args):
    tiers = {int(x) for x in args.tiers.split(",")}
    out = []
    for exp in matrix["experiment"]:
        tier = exp.get("tier", 1)
        if tier not in tiers:
            continue
        for n, t in exp["sizes"]:
            c = cell(exp["name"], n, t)
            if args.cells and not any(fnmatch.fnmatch(c, p) for p in args.cells):
                continue
            if any(fnmatch.fnmatch(c, p) for p in args.skip):
                continue
            reps = exp.get("reps", defaults["reps"])
            for r in args.reps:
                pat, _, k = r.rpartition("=")
                if not pat or fnmatch.fnmatch(c, pat):
                    reps = int(k)
            if args.pilot:
                reps = 1
            for rep in range(reps):
                out.append((tier, n, rep, t, exp["name"], exp))
    out.sort(key=lambda j: j[:5])
    return out


def done(d, args):
    f = d / "run.json"
    if not f.exists():
        return False
    status = json.loads(f.read_text()).get("status", "ok")
    if status == "failed":
        return not args.retry_failed
    if status == "timeout":
        return not args.retry_timeouts
    return True


def history(out):
    """cell -> (wall seconds of its finished runs, largest peak in MB,
    whether one timed out)."""
    h = {}
    for f in out.glob("*/n*-t*/rep*/run.json"):
        try:
            meta = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        c = cell(meta["experiment"], meta["n"], meta["t"])
        walls, peak, late = h.get(c, ([], 0.0, False))
        if meta.get("wall_s") is not None:
            walls.append(meta["wall_s"])
        peak = max(peak, meta.get("peak_rss_mb") or 0.0)
        h[c] = (walls, peak, late or meta.get("status") == "timeout")
    return h


def expected_mb(hist, c):
    return 1.15 * hist.get(c, ([], 0.0, False))[1]


def dry_run(todo, hist, args):
    per = {}
    for _, n, _, t, name, _ in todo:
        c = cell(name, n, t)
        per[c] = per.get(c, 0) + 1
    total_h = 0.0
    longest = 0.0
    print(f"{'cell':<32} {'runs':>4} {'h/run':>7} {'CPU h':>7} {'peak GB':>8}")
    for c, k in per.items():
        walls, peak, late = hist.get(c, ([], 0.0, False))
        h = max(walls) / 3600 if walls else float("nan")
        note = "  (timed out: at least this)" if late else ""
        print(f"{c:<32} {k:>4} {h:>7.2f} {k * h:>7.1f} {peak / 1024:>8.1f}{note}")
        if walls:
            total_h += k * h
            longest = max(longest, h)
    print(f"{len(todo)} run(s), {total_h:.0f} CPU h from the slowest earlier run of each cell; "
          f"at --jobs {args.jobs}: about {max(total_h / args.jobs, longest):.1f} h "
          "if memory does not limit the runs at once")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("matrix")
    ap.add_argument("--out", default="eval/results/crossover")
    ap.add_argument("--binary", default="target/release/polaris")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--tiers", default="1,2,3")
    ap.add_argument("--pilot", action="store_true", help="seed 0 of every cell only")
    ap.add_argument("--timeout-h", type=float, default=8.0)
    ap.add_argument("--reserve-gb", type=float, default=64.0)
    ap.add_argument("--retry-failed", action="store_true")
    ap.add_argument("--retry-timeouts", action="store_true")
    ap.add_argument("--reps", nargs="+", default=[], metavar="N|PAT=N",
                    help="seeds per cell, instead of the matrix's")
    ap.add_argument("--cells", nargs="+", default=[], metavar="PAT", help="keep only these cells")
    ap.add_argument("--skip", nargs="+", default=[], metavar="PAT", help="drop these cells")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    matrix, defaults = run.load_matrix(args.matrix)
    binary = Path(args.binary)
    if not binary.exists():
        sys.exit(f"{binary} not found; run cargo build --release")
    out = Path(args.out)
    todo = [j for j in jobs(matrix, defaults, args)
            if not done(out / j[4] / f"n{j[1]}-t{j[3]}" / f"rep{j[2]}", args)]
    hist = history(out)
    if args.dry_run:
        dry_run(todo, hist, args)
        return
    total = len(todo)
    print(f"{total} run(s) to do, {args.jobs} at a time, timeout {args.timeout_h} h", flush=True)

    running = {}
    finished = 0
    counts = {"ok": 0, "failed": 0, "timeout": 0}

    def stop(*_):
        for p, _ in running.values():
            p.kill()
        sys.exit("interrupted; rerun the same command to resume")

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    def headroom_gb():
        """Memory available once the running runs reach their expected peaks."""
        pending = 0.0
        for pid, (_, job) in running.items():
            now = rss_mb(pid, "VmRSS") or 0.0
            pending += max(0.0, job["expect"] - now)
        return mem_available_gb() - pending / 1024

    def next_job():
        """The first run in order that fits in memory; a run expected to need
        more than the whole machine starts only when nothing else runs."""
        room = headroom_gb() - args.reserve_gb
        for i, j in enumerate(todo):
            need = expected_mb(hist, cell(j[4], j[1], j[3])) / 1024
            if need < room or (not running and room > 0):
                return todo.pop(i), need * 1024
        return None, 0.0

    waiting = False
    while todo or running:
        while todo and len(running) < args.jobs:
            job, expect = next_job()
            if job is None:
                if not running and not waiting:
                    print(f"waiting: {mem_available_gb():.0f} GB available, --reserve-gb is {args.reserve_gb}",
                          flush=True)
                    waiting = True
                break
            waiting = False
            tier, n, rep, t, name, exp = job
            d = out / name / f"n{n}-t{t}" / f"rep{rep}"
            d.mkdir(parents=True, exist_ok=True)
            (d / "run.json").unlink(missing_ok=True)
            cmd = run.sim_command(binary, exp, n, t, rep, d, defaults)
            log = open(d / "sim.log", "w")
            p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
            running[p.pid] = (p, {"d": d, "exp": exp, "n": n, "t": t, "rep": rep, "tier": tier,
                                  "started": time.time(), "peak": 0.0, "expect": expect, "log": log, "cmd": cmd})
        time.sleep(2)
        for pid in list(running):
            p, job = running[pid]
            rss = rss_mb(pid, "VmHWM")
            if rss:
                job["peak"] = max(job["peak"], rss)
            elapsed = time.time() - job["started"]
            code = p.poll()
            if code is None and elapsed > args.timeout_h * 3600:
                p.kill()
                p.wait()
                status = "timeout"
            elif code is None:
                continue
            else:
                status = "ok" if code == 0 else "failed"
            job["log"].close()
            del running[pid]
            finished += 1
            counts[status] += 1
            exp = job["exp"]
            (job["d"] / "run.json").write_text(json.dumps({
                "experiment": exp["name"], "mode": "sim", "protocol": exp["protocol"],
                "broadcast": exp.get("broadcast", "dolev-strong"), "n": job["n"], "t": job["t"],
                "rep": job["rep"], "tier": job["tier"], "input_bytes": exp.get("input_bytes", 0),
                "hosts": ["localhost"], "round_ms": None, "worker_threads": None,
                "byzantine": exp.get("byzantine", job["t"]), "adversary": exp.get("adversary", "mixed"),
                "loe_rounds": exp.get("loe_rounds", "paper"),
                "view_spacing": exp.get("view_spacing"), "share_disclosures": bool(exp.get("share_disclosures")),
                "shared_election": bool(exp.get("shared_election")),
                "exit_codes": [p.returncode], "ok": status == "ok", "status": status,
                "wall_s": round(elapsed, 1), "peak_rss_mb": round(job["peak"], 1),
                "command": [str(c) for c in job["cmd"]],
            }, indent=2))
            print(f"[{finished}/{total}] {exp['name']:<20} n={job['n']:<3} t={job['t']:<3} rep={job['rep']:<2} "
                  f"{status:<7} {elapsed / 60:7.1f} min {job['peak'] / 1024:6.1f} GB  "
                  f"(ok {counts['ok']}, failed {counts['failed']}, timeout {counts['timeout']}, "
                  f"running {len(running)}, free {mem_available_gb():.0f} GB)", flush=True)
    print(f"done: {counts}", flush=True)


if __name__ == "__main__":
    main()
