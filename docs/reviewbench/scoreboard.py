"""Model scoreboard for reviewbot-v1 on the 25 test PRs and all 219 ReviewBench PRs.

Usage:
  python3 -I scoreboard.py snapshot   # copy scoring/timing/usage from $RB_RUNS (/tmp/rbruns) into ./data
  python3 -I scoreboard.py            # print the Markdown tables from ./data

Each run needs data/<tag>/scoring/results.json and results.details.json (ReviewBench
judge output, claude-sonnet-5). timing.txt ("<pr index> <exit> <seconds>" per attempt,
from run.sh) and usage.txt ("<thread> Cost: $x", from usage.sh) are optional.
data/golden holds ReviewBench's golden sets for these PRs (MIT, review-bench/ReviewBench),
which give each covered golden index its own severity and true/false-positive label.
run.sh judges against these saved copies, so indices stay valid if upstream edits its own.
To add a model: build.sh, run.sh, usage.sh, add a RUNS or FULL_RUNS row, snapshot.
"""
import json, os, shutil, statistics, sys

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
SRC = os.environ.get("RB_RUNS", "/tmp/rbruns")

# tag, label, timing/usage dir (None = same tag), usable reviews (recorded at run time), production billing
RUNS = [
    ("cal-sol62-med", "GPT-6.2 Sol, medium (production)", None, "25", "ChatGPT subscription"),
    ("astra63-med", "GPT-6.3 Astra, medium", None, "25", "ChatGPT subscription"),
    ("sol62-med", "GPT-6.2 Sol, medium, old rubric", None, "25", "ChatGPT subscription"),
    ("sol62-high", "GPT-6.2 Sol, high, old rubric", None, "25", "ChatGPT subscription"),
    ("opus55-med", "Claude Opus 5.5, medium, old rubric", None, "25", "Claude subscription"),
    ("neon", "Gemini 4 Neon, medium", None, "25", "Amp credits"),
    ("cal-dsflash", "DeepSeek V4.1 Flash, high", None, "20", "Amp credits"),
    ("cal-gemhydro", "Gemini 4 Hydrogen, high", None, "19", "Amp credits"),
    ("cal-glmflash-lenient", "GLM-5.3-Flash, high, tolerant parser", "cal-glmflash", "23 (7 as production parses)", "Amp credits"),
    ("cal-grok47", "Grok 4.7, high", None, "25", "SuperGrok subscription"),
    ("v2-adapter", "reviewbot-v2 adapter: Sol, then DeepSeek on 2+ highs (end to end)", None, "25", "ChatGPT subscription + Amp credits"),
]
ESCALATION = [
    ("esc-ds", "Sol, then DeepSeek V4.1 Flash on 2+ highs (production)"),
    ("esc-gem", "Sol, then Gemini 4 Hydrogen on 2+ highs"),
]
BASE = "cal-sol62-med"
# Runs that already include a first reviewer; pooling them with BASE would
# credit their own first pass to the second reviewer.
COMBINED = {"v2-adapter"}
# Runs on all 219 PRs (run.sh <tag> <workers> full), in the same row format; the
# first is the baseline for the pooled table. One round each.
FULL_RUNS = [
    ("full-sol62", "GPT-6.2 Sol, medium (production)", None, "219", "ChatGPT subscription"),
]
FULL_ESCALATION = []
ALL = [r[0] for r in RUNS + FULL_RUNS] + [r[0] for r in ESCALATION + FULL_ESCALATION] + ["cal-glmflash"]


def snapshot():
    for tag in ALL:
        dst = os.path.join(DATA, tag)
        os.makedirs(os.path.join(dst, "scoring"), exist_ok=True)
        for rel in ["scoring/results.json", "scoring/results.details.json", "timing.txt", "usage.txt"]:
            src = os.path.join(SRC, tag, rel)
            if os.path.exists(src):
                shutil.copy(src, os.path.join(dst, rel))
    print("snapshot written to", DATA)


def load(tag):
    d = os.path.join(DATA, tag, "scoring")
    res = json.load(open(os.path.join(d, "results.json")))
    det = {p["pr_key"]: p["candidate_findings"] for p in json.load(open(os.path.join(d, "results.details.json")))}
    return res, det


GOLDEN = {}


def golden(pr):
    if pr not in GOLDEN:
        GOLDEN[pr] = json.load(open(os.path.join(DATA, "golden", pr + ".json")))["findings"]
    return GOLDEN[pr]


def covered(det, sev):
    """Distinct true golden issues of a severity that any finding covered, keyed by PR.

    Each covered index is resolved against the golden set itself: one finding can cover
    several golden issues with different severities and labels, so the label of the
    finding's single scored match must not be used. Per run, the totals equal the
    judge's golden_covered_count.
    """
    out = {}
    for pr, fs in det.items():
        g = golden(pr)
        idx = set()
        for f in fs:
            idx |= set(json.loads(str(f.get("covered_golden_indices") or "[]")))
        out[pr] = {i for i in idx if g[i]["tp_fp"] == "tp" and g[i]["severity"] == sev}
    return out


def median_time(tag):
    p = os.path.join(DATA, tag, "timing.txt")
    if not os.path.exists(p):
        return "n/a"
    last = {}
    for line in open(p):
        parts = line.split()
        if len(parts) == 3 and parts[0].isdigit():
            last[parts[0]] = (int(parts[1]), int(parts[2]))  # later attempts replace earlier ones
    ok = [s for e, s in last.values() if e == 0]
    return f"{statistics.median(ok):.0f} s ({len(ok)})" if ok else "n/a"


def credits(tag):
    p = os.path.join(DATA, tag, "usage.txt")
    if not os.path.exists(p):
        return "n/a"
    costs = [float(l.split("$")[1]) for l in open(p) if "$" in l]
    return f"${sum(costs) / len(costs):.2f}" if costs else "n/a (rate-limited)"


def pct(x):
    return f"{100 * x:.1f}"


def section(runs, escalation, base):
    """Prints the quality, speed and cost, and pooled second-reviewer tables for runs on one PR set."""
    base_res, _ = load(base)
    gold = {s: base_res["macro"]["by_severity"][s]["golden_tp_count"] for s in ("high", "medium")}
    cov = {}
    quality, ops = [], []
    for tag, label, aux, usable, billing in runs + [(t, l, None, "", "") for t, l in escalation]:
        res, det = load(tag)
        m = res["macro"]
        h, md, o = m["by_severity"]["high"], m["by_severity"]["medium"], m["overall"]
        f1 = 2 * h["grounded_precision"] * h["grounded_recall"] / ((h["grounded_precision"] + h["grounded_recall"]) or 1)
        cov[tag] = {s: covered(det, s) for s in ("high", "medium")}
        n = {s: sum(len(v) for v in cov[tag][s].values()) for s in cov[tag]}
        fs = [f for v in det.values() for f in v]
        hi = sum(f["message"].startswith(("[high]", "[critical]")) for f in fs)  # the reviewer's own label
        esc = tag in dict(escalation)
        quality.append(f"| {label} | {pct(h['grounded_precision'])} / {pct(h['grounded_recall'])} / **{100 * f1:.1f}** "
                       f"| {pct(md['grounded_precision'])} / {pct(md['grounded_recall'])} | {pct(o['grounded_precision'])} / {pct(o['grounded_recall'])} "
                       f"| {n['high']} | {n['medium']} | {100 * hi / max(len(fs), 1):.0f}% |")
        if not esc:
            ops.append(f"| {label} | {usable} | {median_time(aux or tag)} | {credits(aux or tag)} | {billing} |")
    print(f"| Model | High P / R / F1 | Medium P / R | All P / R | High found (of {gold['high']}) | Medium found (of {gold['medium']}) | Labelled high/critical |")
    print("|---|---|---|---|---|---|---|")
    print("\n".join(quality) + "\n")
    print("| Model | Usable reviews | Median time (completed) | Credits per review | Production billing |")
    print("|---|---|---|---|---|")
    print("\n".join(ops) + "\n")
    if len(runs) < 2:
        return
    print(f"| Second reviewer, findings pooled with {base} on every PR | High found (of {gold['high']}) | Medium found (of {gold['medium']}) |")
    print("|---|---|---|")
    for tag, label, *_ in runs:
        if tag == base or tag in COMBINED:
            continue
        n = {s: sum(len(cov[base][s].get(pr, set()) | cov[tag][s].get(pr, set())) for pr in set(cov[base][s]) | set(cov[tag][s])) for s in ("high", "medium")}
        print(f"| + {label} | {n['high']} | {n['medium']} |")
    print()


def main():
    for root, _, files in os.walk(DATA):
        for name in files:
            with open(os.path.join(root, name), "rb") as f:
                if f.read(40).startswith(b"version https://git-lfs"):
                    sys.exit('data/ holds Git LFS pointers; run: git lfs pull --include="docs/reviewbench/data/**" --exclude=""')
    print("## Test set (25 PRs)\n")
    section(RUNS, ESCALATION, BASE)
    if FULL_RUNS:
        print("## Full set (219 PRs)\n")
        section(FULL_RUNS, FULL_ESCALATION, FULL_RUNS[0][0])


if __name__ == "__main__":
    snapshot() if sys.argv[1:] == ["snapshot"] else main()
