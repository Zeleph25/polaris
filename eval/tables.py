#!/usr/bin/env python3
"""The tables of the evaluation notes, as Markdown, from the campaigns' CSVs.

    tables.py <results-dir>

<results-dir> holds scale/ (claims.csv and runs.csv of the crossover and
scaling campaigns read as one), claims/, spacing/ and, when they have
run, rounds/, lin/, kinds/ and election/, each as eval/claims.py writes
them.

Prints the Remark 1 table (the expected maximum of the broadcast latencies
against lc_BB and against the bound a geometric tail gives), the
dissemination table, the view-spacing tables (measured, then the decision
round at every spacing from the schedule of the views), the table of the
shorter LearnOrExpose round counts, the input-size tables, the bytes
by kind of message, and n parallel WXSD with one election next to the
compiler and the independent baseline.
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
    for c in sorted(by, key=lambda c: c or math.inf):
        rs = [r for r in by[c] if r["seed"] in base]
        if len(rs) < 2:
            continue
        ds = [float(r["decision"]) for r in rs]
        ratios = [float(r["decision"]) / base[r["seed"]] for r in rs]
        m = mean(ratios)
        sd = (sum((x - m) ** 2 for x in ratios) / (len(ratios) - 1)) ** 0.5
        e = 1.96 * sd / math.sqrt(len(ratios))
        mb = mean([float(r["bytes"]) for r in rs]) / 1e6
        views = mean([float(r["views_started"]) for r in rs])
        print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {n} | {t} | {len(rs)} | {R} | {c if c else 'seq.'} | {mean(ds):.1f} | {m:.2f} +- {e:.2f} | {mb:,.0f} | {views:.1f} |")

# 4. View spacing, condensed: one row per cell with c = 1, 8, 32, 128 and sequential.
print("\n## View spacing, condensed\n")
print("| attack | n | t | seeds | R | rounds at c = 1 | c = 8 (paired ratio) | c = 32 | c = 128 | sequential | MB per honest node at c = 1 | c = 8 | c = 32 | c = 128 | sequential |")
print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
for key in sorted(sp, key=lambda k: (k[0] != "chaos", k[1], k[2])):
    attack, n, t = key
    by = sp[key]
    R = math.ceil(2 * n / (n - t)) + 1
    base = {r["seed"]: float(r["decision"]) for r in by[1]}
    def ratio(c):
        xs = [float(r["decision"]) / base[r["seed"]] for r in by.get(c, []) if r["seed"] in base]
        return f"{mean(xs):.2f}" if xs else "-"
    def mb(c):
        xs = [float(r["bytes"]) for r in by.get(c, [])]
        return f"{mean(xs) / 1e6:,.0f}" if xs else "-"
    print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {n} | {t} | {len(by[1])} | {R} | {mean([float(r['decision']) for r in by[1]]):.1f} | "
          f"{ratio(8)} | {ratio(32)} | {ratio(128)} | {ratio(0)} | {mb(1)} | {mb(8)} | {mb(32)} | {mb(128)} | {mb(0)} |")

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


# 6. The decision round at every spacing, from the schedule of the views. A pipelined run decides at the
# largest, over the views u <= U*, of (u - 1) c + R + Lat_BB_u (eval/claims.py checks it on every run),
# and on a given seed neither U* nor the Lat_BB_u change with c, so a run at any spacing gives its
# seed's decision round at every other. Per cell of the 200-seed and scaling campaigns: the mean
# decision round at c = 1, its ratio at multiples of R (an epoch of WXSD is 3R rounds) with the views
# started there, and the largest c that keeps the mean within 5% and within 20% of c = 1.
def view_rounds(r):
    """The broadcast's rounds in the views 1 .. U* of a run, or None if one is missing."""
    by_view = dict(x.split(":") for x in r["bb_views"].split(";") if x)
    try:
        return [int(by_view[str(u)]) for u in range(1, int(r["u_star"]) + 1)]
    except (KeyError, ValueError):
        return None


def decision_at(c, R, rounds):
    return max(u * c + R + lat for u, lat in enumerate(rounds))


schedules = defaultdict(dict)
claims_runs = read(f"{ROOT}/claims/runs.csv") if os.path.exists(f"{ROOT}/claims/runs.csv") else []
for r in claims_runs + scale_runs:
    if r["experiment"] in ("chaos-ic", "mixed-ic") and r["decision"]:
        rounds = view_rounds(r)
        if rounds:
            schedules[(r["experiment"], int(r["n"]), int(r["t"]))][r["seed"]] = rounds

exact = total = 0
for by in sp.values():
    first = {r["seed"]: view_rounds(r) for r in by[1]}
    for c, rs in by.items():
        if c in (0, 1):
            continue
        for r in rs:
            if first.get(r["seed"]):
                n, t = int(r["n"]), int(r["t"])
                total += 1
                exact += decision_at(c, math.ceil(2 * n / (n - t)) + 1, first[r["seed"]]) == int(r["decision"])
print("\n## The decision round at every spacing, from the schedule of the views\n")
print(f"Spacing campaign: the decision round at c > 1 computed from the c = 1 run of the same seed equals the measured one in {exact} of {total} runs.\n")
MULTIPLES = (1, 2, 3, 6, 12)
print("| attack | n | t | seeds | R | mean U* | decision round at c = 1 | "
      + " | ".join(f"c = {'' if k == 1 else k}R: ratio, views started" for k in MULTIPLES)
      + " | largest c within 5% of c = 1 | within 20% |")
print("| --- | --- | --- | --- | --- | --- | --- | " + " | ".join("---" for _ in MULTIPLES) + " | --- | --- |")
for key in sorted(schedules, key=lambda k: (k[0] != "chaos-ic", k[2] / k[1], k[1])):
    exp, n, t = key
    seeds = list(schedules[key].values())
    R = math.ceil(2 * n / (n - t)) + 1

    def at(c):
        ds = [decision_at(c, R, rounds) for rounds in seeds]
        return mean(ds), mean([(d - 1) // c + 1 for d in ds])

    m1 = at(1)[0]

    def largest(delta):
        c = 1
        while at(c + 1)[0] <= (1 + delta) * m1 and c < 10 * 12 * R:
            c += 1
        return c

    cols = " | ".join(f"x{at(k * R)[0] / m1:.2f}, {at(k * R)[1]:.1f}" for k in MULTIPLES)
    print(f"| {'WXSD' if exp == 'chaos-ic' else 'mixed'} | {n} | {t} | {len(seeds)} | {R} | {mean([len(x) for x in seeds]):.2f} | {m1:.1f} | "
          f"{cols} | {largest(0.05)} | {largest(0.20)} |")

# 7. The input size (eval/lin.toml). On a given seed a run sends the same messages at every input
# size, so the bytes a node sends are a line in L_in: bytes = A + B L_in, with B the copies of an
# input it sends. A and B per seed from the 32-byte and 1 KiB runs, the line against the 64 KiB runs,
# and the input size below which a variant of the compiler sends fewer bytes than n parallel WXSD.
VARIANTS = {"ic": "pipelined", "ic-share": "pipelined, shared disclosures", "ic-seq": "sequential",
            "ic-seq-share": "sequential, shared disclosures", "par": "n parallel WXSD"}
KIB = 1024
lin_runs = read(f"{ROOT}/lin/runs.csv") if os.path.exists(f"{ROOT}/lin/runs.csv") else []
if lin_runs:
    at_kib = {(r["experiment"], int(r["n"]), int(r["t"]), r["seed"]): r for r in scale_runs
              if int(r.get("input_bytes") or KIB) == KIB}
    lines = defaultdict(dict)       # (attack, variant, n, t) -> seed -> (A, B)
    big = defaultdict(dict)         # the same -> seed -> bytes measured at the third size
    same = pairs = 0
    for r in lin_runs:
        m = re.fullmatch(r"(chaos|mixed)-(.+)-l\d+k?", r["experiment"])
        if not m or m.group(2) not in VARIANTS:
            continue
        n, t, size = int(r["n"]), int(r["t"]), int(r["input_bytes"])
        other = at_kib.get((f"{m.group(1)}-{m.group(2)}", n, t, r["seed"]))
        if other is None:
            continue
        key = (m.group(1), m.group(2), n, t)
        pairs += 1
        same += r["decision"] == other["decision"]
        if size < KIB:
            B = (float(other["bytes"]) - float(r["bytes"])) / (KIB - size)
            lines[key][r["seed"]] = (float(other["bytes"]) - B * KIB, B)
        else:
            big[key][r["seed"]] = (size, float(r["bytes"]))

    def size_text(x):
        if x >= 1024 * KIB:
            return f"{x / (1024 * KIB):,.0f} MiB"
        return f"{x / KIB:,.0f} KiB" if x >= 10 * KIB or x == KIB else f"{x:,.0f} B"

    print("\n## The input size\n")
    print(f"Runs paired by seed with their 1 KiB run: {pairs}, with the same decision round in {same}.\n")
    print("| attack | construction | n | t | seeds | A: MB a node sends at L_in = 0 | B: copies of an input it sends | "
          "share of the inputs at 1 KiB | fewer bytes than n parallel WXSD | measured over the line at 64 KiB (seeds) |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    cell = {key: (mean([a for a, _ in v.values()]), mean([b for _, b in v.values()])) for key, v in lines.items()}
    for key in sorted(cell, key=lambda k: (k[0], k[2], k[3], list(VARIANTS).index(k[1]))):
        attack, variant, n, t = key
        A, B = cell[key]
        base = cell.get((attack, "par", n, t))
        if variant == "par" or base is None:
            verdict = "-"
        elif B > base[1]:
            limit = (base[0] - A) / (B - base[1])
            verdict = f"below {size_text(limit)}" if limit > 0 else "at no size"
        else:
            verdict = "at every size" if A <= base[0] else f"above {size_text((A - base[0]) / (base[1] - B))}"
        checks = [measured / (lines[key][seed][0] + lines[key][seed][1] * size)
                  for seed, (size, measured) in big.get(key, {}).items() if seed in lines[key]]
        check = f"{mean(checks):.4f} ({len(checks)})" if checks else "-"
        print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {VARIANTS[variant]} | {n} | {t} | {len(lines[key])} | {A / 1e6:,.2f} | {B:,.0f} | "
              f"{B * KIB / (A + B * KIB):.0%} | {verdict} | {check} |")

    SIZES = (32, KIB, 16 * KIB, 256 * KIB, 4096 * KIB)
    print("\n## Bytes of n parallel WXSD over the compiler's, by input size (from the lines)\n")
    print("| attack | construction | n | t | " + " | ".join(size_text(x) for x in SIZES) + " |")
    print("| --- | --- | --- | --- | " + " | ".join("---" for _ in SIZES) + " |")
    for key in sorted(cell, key=lambda k: (k[0], list(VARIANTS).index(k[1]), k[2], k[3])):
        attack, variant, n, t = key
        base = cell.get((attack, "par", n, t))
        if variant == "par" or base is None:
            continue
        A, B = cell[key]
        ratios = " | ".join(f"{(base[0] + base[1] * x) / (A + B * x):.2f}" for x in SIZES)
        print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {VARIANTS[variant]} | {n} | {t} | {ratios} |")

# 8. Where the bytes go (eval/kinds.toml). The bytes a node sends by kind of message, at two input
# sizes on the same seeds, are a line in L_in kind by kind: its slope is the copies of an input the
# node sends in messages of that kind, its intercept their bytes that do not depend on the inputs.
kinds_path = f"{ROOT}/kinds/kinds.csv"
if os.path.exists(kinds_path):
    by_size = defaultdict(dict)     # (attack, variant, n, t, seed, kind) -> input size -> bytes
    for r in read(kinds_path):
        m = re.fullmatch(r"(chaos|mixed)-(.+)-l\d+k?", r["experiment"])
        if m and m.group(2) in VARIANTS:
            key = (m.group(1), m.group(2), int(r["n"]), int(r["t"]), r["seed"], r["kind"])
            by_size[key][int(r["input_bytes"])] = float(r["bytes"])
    parts = defaultdict(lambda: defaultdict(list))      # (attack, variant, n, t) -> kind -> [(A, B)] over the seeds
    for (attack, variant, n, t, seed, kind), sizes in by_size.items():
        if len(sizes) >= 2:
            small, large = min(sizes), max(sizes)
            B = (sizes[large] - sizes[small]) / (large - small)
            parts[(attack, variant, n, t)][kind].append((sizes[large] - B * large, B))
    cells = {}
    for key, kinds in parts.items():
        seeds = max(len(v) for v in kinds.values())
        cells[key] = (seeds, {kind: (sum(a for a, _ in v) / seeds, sum(b for _, b in v) / seeds) for kind, v in kinds.items()})
    order = sorted(cells, key=lambda k: (k[0], list(VARIANTS).index(k[1]), k[2], k[3]))

    def kind_table(title, total_label, pick, scale, preferred):
        totals = defaultdict(float)
        for _, kinds in cells.values():
            for kind, line in kinds.items():
                totals[kind] += max(pick(line), 0)
        shown = [k for k in preferred if totals.get(k, 0) > 0]
        shown += sorted((k for k in totals if k not in shown and totals[k] > 0.005 * sum(totals.values())),
                        key=lambda k: -totals[k])
        print(f"\n### {title}\n")
        print(f"| attack | construction | n | t | seeds | {total_label} | " + " | ".join(shown) + " |")
        print("| --- | --- | --- | --- | --- | --- | " + " | ".join("---" for _ in shown) + " |")
        for key in order:
            attack, variant, n, t = key
            seeds, kinds = cells[key]
            total = sum(pick(line) for line in kinds.values())
            shares = " | ".join(f"{pick(kinds[k]) / total:.0%}" if k in kinds else "-" for k in shown)
            print(f"| {'WXSD' if attack == 'chaos' else 'mixed'} | {VARIANTS[variant]} | {n} | {t} | {seeds} | "
                  f"{total / scale:,.{0 if scale == 1 else 2}f} | {shares} |")

    print("\n## Where the bytes go")
    kind_table("The copies of an input a node sends, by kind of message", "B: copies of an input",
               lambda line: line[1], 1, ["disclose", "loe-disclose", "bb-propose", "bb-equivocation", "bb-chain"])
    kind_table("The bytes that do not depend on the inputs, by kind of message", "A: MB at L_in = 0",
               lambda line: line[0], 1e6,
               ["loe-accuse", "bb-accuse", "accuse", "bb-vote", "bb-commit", "bb-propose", "bb-equivocation",
                "loe-disclose", "disclose"])


# n parallel WXSD with one election (eval/election.toml, decision 24) next to the compiler and the
# independent baseline on the same cells and seeds: mean decision round and MB per honest node. Under the
# WXSD adversary every run decides at T e - T/3 or one round later, e the first epoch after the first
# with an honest leader; the mean of T e - T/3 over the leaders the seeds drew, and its expectation
# T (1/p + 2/3) with T = 3R and p = (n - t) / n.
if os.path.exists(f"{ROOT}/election/runs.csv"):
    election_runs = read(f"{ROOT}/election/runs.csv")

    def runs_of(rows, exp, n, t):
        return [r for r in rows if r["experiment"] == exp and int(r["n"]) == n and int(r["t"]) == t]

    print("\n## n parallel WXSD with one election\n")
    print("| attack | n | t | seeds | compiler | n x WXSD, independent | n x WXSD, one election "
          "| T e - T/3, drawn leaders | T (1/p + 2/3) | one election / compiler "
          "| MB: compiler | MB: independent | MB: one election |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    cells = sorted({(r["experiment"].split("-")[0], int(r["n"]), int(r["t"])) for r in election_runs},
                   key=lambda k: (k[0] != "chaos", k[1], k[2]))
    for attack, n, t in cells:
        comp = runs_of(scale_runs, f"{attack}-ic", n, t)
        ind = runs_of(scale_runs, f"{attack}-par", n, t)
        one = runs_of(election_runs, f"{attack}-par-shared", n, t)
        T = 3 * (-(-2 * n // (n - t)) + 1)

        def rounds(rs):
            return f"{mean([float(r['decision']) for r in rs]):.1f}" if rs else "-"

        def mb(rs):
            return f"{mean([float(r['bytes']) for r in rs]) / 1e6:.2f}" if rs else "-"

        drawn = [T * int(r["epoch"]) - T // 3 for r in one if r.get("epoch")]
        chaos = attack == "chaos"
        ratio = (f"{mean([float(r['decision']) for r in one]) / mean([float(r['decision']) for r in comp]):.2f}"
                 if one and comp else "-")
        print(f"| {'WXSD' if chaos else 'mixed'} | {n} | {t} | {len(comp)}/{len(ind)}/{len(one)} | {rounds(comp)} | "
              f"{rounds(ind)} | {rounds(one)} | {f'{mean(drawn):.1f}' if chaos and drawn else '-'} | "
              f"{f'{T * (n / (n - t) + 2 / 3):.1f}' if chaos else '-'} | {ratio} | "
              f"{mb(comp)} | {mb(ind)} | {mb(one)} |")
