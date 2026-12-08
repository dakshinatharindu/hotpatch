#!/usr/bin/env python3
"""T1.4 / E5: derive each CVE's hardware-dependence class from the hand labels.

Input : experiments/e5_hwstate/labels.csv            (batch 1: one row per inventory row)
        experiments/e5_hwstate/labels_pool.csv       (batch 2: Zephyr-pool CVEs selected by POOL_RE)
        experiments/e5_hwstate/labels_pool_btll.csv  (batch 3: remaining pool CVEs selected by BT_LL_RE)
Output: results/e5/hw_state.csv   (labels + derived class, column `set` names the batch)
        results/e5/summary.json   (shares under each reading of G3, per population, and a
                                   bound from the pool CVEs no batch has labelled yet)

Class rule (TASKS.md T1.4; DECISIONS.md 2026-12-07). The label columns record
what the fix's check reads and where it runs; the class is derived, never typed:
  hw-reg  : hw_value == mmio   (predicate reads a peripheral register / DMA descriptor
            field, incl. an external chip's status read over a bus), or
            check_context in {driver, isr}  (check runs in peripheral-driver code or
            in interrupt context)
  hw-data : else reads_input == y  (check reads bytes a peripheral delivered in the
            triggering transaction, or values computed from them)
  sw      : else
  unclassified : no fix located (fix_kind == none); excluded from the shares.
Other readings (not classes): hw-reg without platform-dependent context; hw-reg or
hw_value == driver-reported; the loose hw-reg + hw-data.

    python3 experiments/e5_hwstate/classify.py
"""
import csv, json, os, re, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LABELS = {"inventory": os.path.join(HERE, "labels.csv"),
          "zephyr-pool": os.path.join(HERE, "labels_pool.csv"),
          "zephyr-pool-btll": os.path.join(HERE, "labels_pool_btll.csv")}
INV = os.path.join(ROOT, "results/e1/inventory.csv")
POOL = os.path.join(ROOT, "experiments/e1_inventory/zephyr_advisories_2017-2025.md")
# Batch-2 selection: pool CVEs whose advisory component names a driver / USB / CAN / IPM / IRQ.
POOL_RE = re.compile(r"driver|usb|\bcan\b|canbus|ipm|irq|isr", re.I)
# Batch-3 selection: of the pool CVEs left after batch 2, those whose component names
# BT Link Layer / controller code. Written after reading the list (DECISIONS 2026-12-08).
BT_LL_RE = re.compile(r"\bLL\b|LL_|CONNECT_IND|link layer|controller|peripheral connection", re.I)
OUT = os.path.join(ROOT, "results/e5")

ENUMS = {
    "fix_kind": {"official", "proposed", "excerpt", "none"},
    "reads_input": {"y", "n", "unknown"},
    "hw_value": {"mmio", "driver-reported", "none", "unknown"},
    "check_context": {"thread", "driver", "isr", "exception", "unknown"},
    "context_platform_dependent": {"y", "n"},
    "side_effect_read": {"none", "hw", "sw-stream", "unknown"},
    "confidence": {"high", "medium", "low"},
    "method": {"manual"},
}


def derive(r):
    if r["fix_kind"] == "none":
        return "unclassified", ""
    why = []
    if r["hw_value"] == "mmio":
        why.append("mmio")
    if r["check_context"] in ("driver", "isr"):
        why.append(r["check_context"])
    if why:
        return "hw-reg", "+".join(why)
    if r["reads_input"] == "y":
        return "hw-data", ""
    return "sw", ""


def expected_cves():
    """Expected CVE set per label file, plus the pool CVEs no batch has labelled yet."""
    inv = [r["cve"] for r in csv.DictReader(open(INV))]
    exp = {"inventory": inv, "zephyr-pool": [], "zephyr-pool-btll": []}
    rest = []
    for line in open(POOL):
        if line.startswith("- CVE-"):
            cve, comp = [x.strip() for x in line[2:].split("|")[:2]]
            if cve in inv:
                continue
            if POOL_RE.search(f"{cve} | {comp}"):
                exp["zephyr-pool"].append(cve)
            elif BT_LL_RE.search(comp):
                exp["zephyr-pool-btll"].append(cve)
            else:
                rest.append((cve, comp))
    return exp, rest


def share(n, d):
    return {"n": n, "of": d, "pct": round(100.0 * n / d, 1) if d else None}


def summarize(rows):
    # Per CVE: rows split by AutoPatch (CVE-2018-16528_1/_2) count once and must agree.
    by_cve = {}
    for r in rows:
        base = re.sub(r"_\d+$", "", r["cve"])
        if base in by_cve and by_cve[base]["class"] != r["class"]:
            sys.exit(f"{base}: parts disagree on class")
        by_cve.setdefault(base, r)
    allc = list(by_cve.values())
    done = [r for r in allc if r["class"] != "unclassified"]
    d = len(done)
    cls = Counter(r["class"] for r in allc)
    hwreg = [r for r in done if r["class"] == "hw-reg"]
    mmio = [r for r in hwreg if "mmio" in r["hw_reg_reason"]]
    fixed_ctx = [r for r in hwreg if r["context_platform_dependent"] == "n" or "mmio" in r["hw_reg_reason"]]
    drv = [r for r in done if r["class"] == "hw-reg" or r["hw_value"] == "driver-reported"]
    hi = [r for r in done if r["confidence"] == "high"]
    off = [r for r in done if r["fix_kind"] == "official"]
    strict = share(len(hwreg), d)
    return {
        "cves": len(allc),
        "classified_cves": d,
        "unclassified_cves": cls["unclassified"],
        "by_class": dict(sorted(cls.items())),
        "readings": {
            "strict_hw_reg (TASKS T1.4: decides G3)": strict,
            "hw_reg_without_platform_dependent_context": share(len(fixed_ctx), d),
            "hw_reg_predicate_reads_mmio": share(len(mmio), d),
            "hw_reg_or_driver_reported_value": share(len(drv), d),
            "loose_hw_reg_or_hw_data (PAPER_PLAN wording)": share(cls["hw-reg"] + cls["hw-data"], d),
            "sw": share(cls["sw"], d),
        },
        "G3_strict_pass": strict["pct"] is not None and strict["pct"] >= 25,
        "strict_hw_reg_high_confidence_only": share(sum(r["class"] == "hw-reg" for r in hi), len(hi)),
        "strict_hw_reg_official_fixes_only": share(sum(r["class"] == "hw-reg" for r in off), len(off)),
        "hw_reg_reasons": dict(sorted(Counter(r["hw_reg_reason"] for r in hwreg).items())),
        "hw_reg_cves": [f"{r['cve']} ({r['hw_reg_reason']}"
                        f"{', platform-dependent' if r['context_platform_dependent'] == 'y' else ''})"
                        for r in hwreg],
        "fix_kind": dict(sorted(Counter(r["fix_kind"] for r in allc).items())),
        "hw_value": dict(sorted(Counter(r["hw_value"] for r in done).items())),
        "check_context": dict(sorted(Counter(r["check_context"] for r in done).items())),
        "side_effect_read": dict(sorted(Counter(r["side_effect_read"] for r in done).items())),
        "confidence": dict(sorted(Counter(r["confidence"] for r in done).items())),
        "by_class_and_project": {p: dict(sorted(Counter(r["class"] for r in done if r["project"] == p).items()))
                                 for p in sorted({r["project"] for r in done})},
    }


def main():
    expect, rest = expected_cves()
    rows, errs = [], []
    for name, path in LABELS.items():
        part = list(csv.DictReader(open(path)))
        got = [r["cve"] for r in part]
        if sorted(got) != sorted(expect[name]):
            errs.append(f"{name}: missing={sorted(set(expect[name]) - set(got))} "
                        f"extra={sorted(set(got) - set(expect[name]))}")
        if len(set(got)) != len(got):
            errs.append(f"{name}: duplicate cve rows")
        for r in part:
            for col, ok in ENUMS.items():
                if r.get(col) not in ok:
                    errs.append(f"{name} {r['cve']}: {col}={r.get(col)!r} not in {sorted(ok)}")
            r["set"] = name
            r["class"], r["hw_reg_reason"] = derive(r)
        rows += part
    if errs:
        sys.exit("labels invalid:\n  " + "\n  ".join(errs))

    os.makedirs(OUT, exist_ok=True)
    first = ["cve", "set", "project", "class", "hw_reg_reason"]
    cols = first + [c for c in rows[0] if c not in first]
    with open(os.path.join(OUT, "hw_state.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    pick = lambda *sets: [r for r in rows if r["set"] in sets]
    union = summarize(rows)
    # How far the unlabelled rest of the pool could move G3 (bound, not a measurement).
    hw, d = len(union["hw_reg_cves"]), union["classified_cves"]
    total = d + len(rest)
    rest_of_pool = {
        "unlabelled_cves": len(rest),
        "hw_reg_needed_among_them_for_G3_over_inventory_plus_full_pool":
            max(0, -(-(25 * total - 100 * hw) // 100)),
        "of_total": total,
    }
    summary = {
        "G3_threshold_pct": 25,
        "selection_regex": {"zephyr-pool (batch 2)": POOL_RE.pattern,
                            "zephyr-pool-btll (batch 3)": BT_LL_RE.pattern},
        "populations": {
            "inventory": summarize(pick("inventory")),
            "zephyr_pool_batch2": summarize(pick("zephyr-pool")),
            "zephyr_pool_batch3_bt_ll": summarize(pick("zephyr-pool-btll")),
            "inventory_plus_pool_batch2 (biased up: batch 2 was selected by component name)":
                summarize(pick("inventory", "zephyr-pool")),
            "inventory_plus_pool_batches2_3 (biased up: batches 2-3 were selected by component name)":
                union,
        },
        "rest_of_pool_unlabelled": rest_of_pool,
    }
    json.dump(summary, open(os.path.join(OUT, "summary.json"), "w"), indent=2)
    for name, s in summary["populations"].items():
        print(f"== {name}: {s['classified_cves']} CVEs, by_class {s['by_class']}")
        for k, v in s["readings"].items():
            print(f"   {k:55s} {v['n']:3d}/{v['of']:<3d} {v['pct']}%")
        print(f"   G3_strict_pass={s['G3_strict_pass']}  hi-conf {s['strict_hw_reg_high_confidence_only']}"
              f"  official {s['strict_hw_reg_official_fixes_only']}")
    print(f"== rest of pool: {rest_of_pool['unlabelled_cves']} unlabelled; G3 over all "
          f"{total} needs {rest_of_pool['hw_reg_needed_among_them_for_G3_over_inventory_plus_full_pool']}"
          f" of them hw-reg")

if __name__ == "__main__":
    main()
