#!/usr/bin/env python3
"""The tables of the evaluation notes, as Markdown, from the campaigns' CSVs.

    tables.py <results-dir>

Prints the Remark 1 table (the expected maximum of the broadcast latencies
against lc_BB and against the bound a geometric tail gives), the
dissemination table, and the view-spacing tables.
"""

import csv
import os
import math
import re
import sys
from collections import defaultdict

ROOT = sys.argv[1]


def read(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


scale_runs = read(f"{ROOT}/scale/runs.csv")
scale_claims = read(f"{ROOT}/scale/claims.csv")
spacing_runs = read(f"{ROOT}/spacing/runs.csv")


def mean(xs):
    return sum(xs) / len(xs)


# 1. The remark after Theorem 5.1: E[max_{u <= U*} Lat_BB_u] against lc_BB, 1/eps, 1 + ln(1/eps), and the
# bound a geometric tail gives with q = eps: L_min + T (ceil(ln(1/eps) / ln(1/(1-eps))) + 1/eps - 1),
# the expected maximum over Geom(eps) many views of latencies that decide within a Geom(q) number
# of epochs, where an epoch of WXSD is T = 3R rounds (three TrustCast phases of R = ceil(2n/(n-t)) + 1 rounds)
# and a decision in the first epoch takes L_min = 2R + 1 rounds; both match the broadcast
# latencies in runs.csv (11, 26, 41, ... at t = n/2; 19, 46, 73, ... at t = 3n/4).
print("## The expected maximum of the broadcast latencies\n")
print("| attack | n | t | seeds | 1/eps | mean X | E[max Lat_BB, u <= U*] | lc_BB | ratio | 1 + ln(1/eps) | geometric-tail bound, q = eps | measured / bound |")
print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
cells = defaultdict(list)
for r in scale_runs:
    if r["experiment"] in ("chaos-ic", "mixed-ic"):
        cells[(r["experiment"], int(r["n"]), int(r["t"]))].append(r)
for key in sorted(cells, key=lambda k: (k[0] != "chaos-ic", k[1], k[2])):
    exp, n, t = key
    rs = cells[key]
    eps = (n - t) / n
    bbmax = [float(r["bb_max"]) for r in rs if r["bb_max"]]
    lats = []
    for r in rs:
        for item in r["bb_views"].split(";"):
            if item:
                lats.append(int(item.split(":")[1]))
    xs = [float(r["x"]) for r in rs if r["x"]]
    lc = mean(lats)
    emax = mean(bbmax)
    R = math.ceil(2 * n / (n - t)) + 1
    lmin, T = 2 * R + 1, 3 * R
    assert min(lats) == lmin, (key, min(lats), lmin)
    K = math.ceil(math.log(1 / eps) / math.log(1 / (1 - eps)))
    bound = lmin + T * (K + 1 / eps - 1)
    print(f"| {'WXSD' if exp == 'chaos-ic' else 'mixed'} | {n} | {t} | {len(rs)} | {1/eps:.2f} | {mean(xs):.2f} | {emax:.1f} | {lc:.1f} | {emax/lc:.2f} | {1 + math.log(1/eps):.2f} | {bound:.0f} | {emax/bound:.2f} |")

# 2. Dissemination: bytes a node sends outside the views against (n - 1)(L_in + 64).
print("\n## Dissemination table\n")
print("| variant | n | bytes a node sends outside the views | (n - 1)(L_in + 64) | ratio |")
print("| --- | --- | --- | --- | --- |")
for exp in ("chaos-ic", "chaos-ic-seq-share"):
    for r in sorted((r for r in scale_claims if r["experiment"] == exp and int(r["t"]) * 4 == int(r["n"]) * 3), key=lambda r: int(r["n"])):
        print(f"| {exp} | {r['n']} | {float(r['run_level_mean']):,.0f} | {float(r['run_level_expected']):,.0f} | {float(r['run_level_ratio']):.2f} |")

# 3. View spacing: decision round and bytes per honest node against c, paired ratios to c = 1.
print("\n## View spacing table\n")
print("| attack | n | t | seeds | R | c | decision round | relative to c = 1 (paired, 95% CI) | MB per honest node | views started |")
print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
sp = defaultdict(lambda: defaultdict(list))
for r in spacing_runs:
    m = re.fullmatch(r"(chaos|mixed)-ic-c(\d+)", r["experiment"])
    sp[(m.group(1), int(r["n"]), int(r["t"]))][int(m.group(2))].append(r)
for key in sorted(sp, key=lambda k: (k[0] != "chaos", k[1], k[2])):
    attack, n, t = key
    by = sp[key]
    R = math.ceil(2 * n / (n - t)) + 1
    base = {r["seed"]: float(r["decision"]) for r in by[1]}
    for c in (1, 2, 4, 8, 16, 32, 0):
        rs = by[c]
        ds = [float(r["decision"]) for r in rs]
        ratios = [float(r["decision"]) / base[r["seed"]] for r in rs]
        m = mean(ratios)
        sd = (sum((x - m) ** 2 for x in ratios) / (len(ratios) - 1)) ** 0.5
        e = 1.96 * sd / math.sqrt(len(ratios))
        mb = mean([float(r["bytes"]) for r in rs]) / 1e6
        views = mean([float(r["views_started"]) for r in rs])
        print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {n} | {t} | {len(rs)} | {R} | {c if c else 'seq.'} | {mean(ds):.1f} | {m:.2f} +- {e:.2f} | {mb:,.0f} | {views:.1f} |")

# 4. View spacing, condensed: one row per cell with c = 1, 8, 32 and sequential.
print("\n## View spacing, condensed\n")
print("| attack | n | t | seeds | R | rounds at c = 1 | c = 8 (paired ratio) | c = 32 (paired ratio) | sequential (paired ratio) | MB per honest node at c = 1 | c = 8 | c = 32 | sequential |")
print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
for key in sorted(sp, key=lambda k: (k[0] != "chaos", k[1], k[2])):
    attack, n, t = key
    by = sp[key]
    R = math.ceil(2 * n / (n - t)) + 1
    base = {r["seed"]: float(r["decision"]) for r in by[1]}
    def ratio(c):
        xs = [float(r["decision"]) / base[r["seed"]] for r in by[c]]
        return mean(xs)
    def mb(c):
        return mean([float(r["bytes"]) for r in by[c]]) / 1e6
    print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {n} | {t} | {len(by[1])} | {R} | {mean([float(r['decision']) for r in by[1]]):.1f} | "
          f"{ratio(8):.2f} | {ratio(32):.2f} | {ratio(0):.2f} | {mb(1):,.0f} | {mb(8):,.0f} | {mb(32):,.0f} | {mb(0):,.0f} |")

# 5. The shorter LearnOrExpose round counts (eval/rounds.toml) against the paper's R:
# decision rounds of the compiler cells, and the latency-bound checks of the three attacks.
rounds_claims = read(f"{ROOT}/rounds/claims.csv") if os.path.exists(f"{ROOT}/rounds/claims.csv") else []
if rounds_claims:
    print("\n## Shorter round counts\n")
    print("| attack | n | t | R (paper) | decision round (seeds) | R (diameter) | decision round | R (layers) | decision round | split, crafting, boundary under layers: latency checks |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    paper = {(r["experiment"], int(r["n"]), int(r["t"])): r for r in read(f"{ROOT}/claims/claims.csv")}
    cells = {(r["experiment"], int(r["n"]), int(r["t"])): r for r in rounds_claims}
    for attack in ("chaos", "mixed"):
        for (exp, n, t), p in sorted(paper.items(), key=lambda kv: (kv[0][1], kv[0][2])):
            if exp != f"{attack}-ic" or (f"{attack}-ic-layers", n, t) not in cells:
                continue
            d = cells[(f"{attack}-ic-diameter", n, t)]
            l = cells[(f"{attack}-ic-layers", n, t)]
            checks = ", ".join(f"{cells[(f'{a}-ic-layers', n, t)]['latency_pass']}/{cells[(f'{a}-ic-layers', n, t)]['latency_total']}"
                               for a in ("split", "crafting", "boundary"))
            print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {n} | {t} | {p['R']} | {float(p['decision_mean']):.1f} ({p['runs']}) | "
                  f"{d['R']} | {float(d['decision_mean']):.1f} ({d['runs']}) | {l['R']} | {float(l['decision_mean']):.1f} ({l['runs']}) | {checks} |")
