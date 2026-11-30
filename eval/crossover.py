#!/usr/bin/env python3
"""Runs the sim-mode experiments of a matrix many at a time, for long
campaigns on one large machine.

    eval/crossover.py eval/crossover.toml --out eval/results/crossover [--jobs 40]
        [--tiers 1,2,3] [--pilot] [--timeout-h 8] [--reserve-gb 64]

Every run writes the same files as eval/run.py, so eval/aggregate.py and
eval/crossover_report.py read the results. On top of them, run.json
records a status: "ok", "failed" (the simulator exited with an error, for
example because an honest node was still running at max_rounds) or
"timeout" (killed after --timeout-h hours), and the run's peak memory.

Runs go in order of tier, then size, then seed, so that every cell of the
first tier has a few seeds before any cell has many. A run whose run.json
says ok or timeout is skipped, so an interrupted campaign resumes where it
stopped; --retry-failed also reruns the failed ones. A run starts only
while the machine has more than --reserve-gb of memory available.

--pilot runs seed 0 of every cell and prints each run's time and memory,
to size --jobs and --timeout-h before the full campaign.
"""

import argparse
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


def peak_rss_mb(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) / 1024
    except OSError:
        pass
    return None


def jobs(matrix, defaults, tiers, pilot):
    out = []
    for exp in matrix["experiment"]:
        tier = exp.get("tier", 1)
        if tier not in tiers:
            continue
        reps = 1 if pilot else exp.get("reps", defaults["reps"])
        for n, t in exp["sizes"]:
            for rep in range(reps):
                out.append((tier, n, rep, t, exp["name"], exp))
    out.sort(key=lambda j: j[:5])
    return out


def done(d, retry_failed):
    f = d / "run.json"
    if not f.exists():
        return False
    status = json.loads(f.read_text()).get("status", "ok")
    return status in ("ok", "timeout") or (status == "failed" and not retry_failed)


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
    args = ap.parse_args()

    matrix, defaults = run.load_matrix(args.matrix)
    binary = Path(args.binary)
    if not binary.exists():
        sys.exit(f"{binary} not found; run cargo build --release")
    out = Path(args.out)
    tiers = {int(x) for x in args.tiers.split(",")}
    todo = [j for j in jobs(matrix, defaults, tiers, args.pilot)
            if not done(out / j[4] / f"n{j[1]}-t{j[3]}" / f"rep{j[2]}", args.retry_failed)]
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

    waiting = False
    while todo or running:
        if todo and not running and mem_available_gb() <= args.reserve_gb and not waiting:
            print(f"waiting: {mem_available_gb():.0f} GB available, --reserve-gb is {args.reserve_gb}", flush=True)
            waiting = True
        while todo and len(running) < args.jobs and mem_available_gb() > args.reserve_gb:
            waiting = False
            tier, n, rep, t, name, exp = todo.pop(0)
            d = out / name / f"n{n}-t{t}" / f"rep{rep}"
            d.mkdir(parents=True, exist_ok=True)
            (d / "run.json").unlink(missing_ok=True)
            cmd = run.sim_command(binary, exp, n, t, rep, d, defaults)
            log = open(d / "sim.log", "w")
            p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
            running[p.pid] = (p, {"d": d, "exp": exp, "n": n, "t": t, "rep": rep, "tier": tier,
                                  "started": time.time(), "peak": 0.0, "log": log, "cmd": cmd})
        time.sleep(2)
        for pid in list(running):
            p, job = running[pid]
            rss = peak_rss_mb(pid)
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
                "view_spacing": exp.get("view_spacing"), "share_disclosures": bool(exp.get("share_disclosures")),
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
