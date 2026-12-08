#!/usr/bin/env python3
"""T1.4 / E5: derive each CVE's hardware-dependence class from the hand labels.

Input : experiments/e5_hwstate/labels.csv  (method=manual; one row per inventory row)
Output: results/e5/hw_state.csv   (labels + derived class)
        results/e5/summary.json   (shares under each reading of G3)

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
Middle reading (not a class): hw-reg, or hw_value == driver-reported (a length/status
the driver obtained from the peripheral for this transfer, read as reported).

    python3 experiments/e5_hwstate/classify.py
"""
import csv, json, os, re, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LABELS = os.path.join(HERE, "labels.csv")
INV = os.path.join(ROOT, "results/e1/inventory.csv")
OUT = os.path.join(ROOT, "results/e5")

ENUMS = {
    "fix_kind": {"official", "proposed", "excerpt", "none"},
    "reads_input": {"y", "n", "unknown"},
    "hw_value": {"mmio", "driver-reported", "none", "unknown"},
    "check_context": {"thread", "driver", "isr", "exception", "unknown"},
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


def share(n, d):
    return {"n": n, "of": d, "pct": round(100.0 * n / d, 1) if d else None}


def main():
    rows = list(csv.DictReader(open(LABELS)))
    errs = []
    for r in rows:
        for col, ok in ENUMS.items():
            if r[col] not in ok:
                errs.append(f"{r['cve']}: {col}={r[col]!r} not in {sorted(ok)}")
    inv = [r["cve"] for r in csv.DictReader(open(INV))]
    lab = [r["cve"] for r in rows]
    if sorted(inv) != sorted(lab):
        errs.append(f"labels vs inventory mismatch: missing={sorted(set(inv)-set(lab))} "
                    f"extra={sorted(set(lab)-set(inv))}")
    if len(set(lab)) != len(lab):
        errs.append("duplicate cve rows in labels.csv")
    if errs:
        sys.exit("labels.csv invalid:\n  " + "\n  ".join(errs))

    for r in rows:
        r["class"], r["hw_reg_reason"] = derive(r)

    os.makedirs(OUT, exist_ok=True)
    cols = ["cve", "project", "class", "hw_reg_reason"] + \
        [c for c in rows[0].keys() if c not in ("cve", "project", "class", "hw_reg_reason")]
    with open(os.path.join(OUT, "hw_state.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    # Shares are per CVE: rows split by AutoPatch (CVE-2018-16528_1/_2) count once,
    # and must agree on class.
    by_cve = {}
    for r in rows:
        base = re.sub(r"_\d+$", "", r["cve"])
        if base in by_cve and by_cve[base]["class"] != r["class"]:
            sys.exit(f"{base}: parts disagree on class")
        by_cve.setdefault(base, r)
    done = [r for r in by_cve.values() if r["class"] != "unclassified"]
    d = len(done)
    cls = Counter(r["class"] for r in by_cve.values())
    hwreg = [r for r in done if r["class"] == "hw-reg"]
    mmio = [r for r in hwreg if "mmio" in r["hw_reg_reason"]]
    drv = [r for r in done if r["class"] == "hw-reg" or r["hw_value"] == "driver-reported"]
    hi = [r for r in done if r["confidence"] == "high"]
    off = [r for r in done if r["fix_kind"] == "official"]
    summary = {
        "rows": len(rows),
        "cves": len(by_cve),
        "classified_cves": d,
        "unclassified_cves": sum(r["class"] == "unclassified" for r in by_cve.values()),
        "by_class": dict(sorted(cls.items())),
        "by_project_classified": dict(sorted(Counter(r["project"] for r in done).items())),
        "G3_threshold_pct": 25,
        "readings": {
            "strict_hw_reg (TASKS T1.4: decides G3)": share(len(hwreg), d),
            "hw_reg_predicate_reads_mmio_only": share(len(mmio), d),
            "hw_reg_or_driver_reported_value": share(len(drv), d),
            "loose_hw_reg_or_hw_data (PAPER_PLAN wording)": share(cls["hw-reg"] + cls["hw-data"], d),
            "sw": share(cls["sw"], d),
        },
        "strict_hw_reg_high_confidence_only": share(
            sum(r["class"] == "hw-reg" for r in hi), len(hi)),
        "strict_hw_reg_official_fixes_only": share(
            sum(r["class"] == "hw-reg" for r in off), len(off)),
        "fix_kind": dict(sorted(Counter(r["fix_kind"] for r in by_cve.values()).items())),
        "hw_value": dict(sorted(Counter(r["hw_value"] for r in done).items())),
        "by_class_and_project": {p: dict(sorted(Counter(r["class"] for r in done if r["project"] == p).items()))
                                 for p in sorted({r["project"] for r in done})},
        "hw_reg_reasons": dict(Counter(r["hw_reg_reason"] for r in hwreg)),
        "side_effect_read": dict(sorted(Counter(r["side_effect_read"] for r in done).items())),
        "check_context": dict(sorted(Counter(r["check_context"] for r in done).items())),
        "confidence": dict(sorted(Counter(r["confidence"] for r in done).items())),
        "hw_reg_cves": [f"{r['cve']} ({r['hw_reg_reason']})" for r in hwreg],
    }
    strict = summary["readings"]["strict_hw_reg (TASKS T1.4: decides G3)"]["pct"]
    summary["G3_strict_pass"] = strict is not None and strict >= 25
    json.dump(summary, open(os.path.join(OUT, "summary.json"), "w"), indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
