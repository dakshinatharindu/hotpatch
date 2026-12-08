#!/usr/bin/env python3
"""T1.4 step 1b: summarize the fetched NVD records (status, description, fix-ish refs).

Reads third_party/e5-refs/nvd/*.json (untrusted data) and writes
experiments/e5_hwstate/nvd_refs.tsv: cve, status, cwe, description (truncated),
references that point at code (commit / pull / advisory / patch-tagged).

    python3 -I experiments/e5_hwstate/nvd_refs.py
"""
import glob, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(ROOT, "third_party/e5-refs/nvd")
CODE = re.compile(r"/(commit|commits|pull|security/advisories|compare)/|/advisories/GHSA|"
                  r"\.patch$|\.diff$")


def clean(s):
    return re.sub(r"\s+", " ", s).replace("\t", " ").strip()


rows = []
for path in sorted(glob.glob(os.path.join(SRC, "*.json"))):
    cve = os.path.basename(path)[:-5]
    vulns = json.load(open(path)).get("vulnerabilities", [])
    if not vulns:
        rows.append([cve, "not-in-nvd", "", "", ""])
        continue
    c = vulns[0]["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w["description"]})
    refs = []
    for r in c.get("references", []):
        tags = r.get("tags", [])
        if CODE.search(r["url"]) or "Patch" in tags:
            refs.append(r["url"] + (" [" + ",".join(tags) + "]" if tags else ""))
    rows.append([cve, c.get("vulnStatus", ""), ",".join(cwes), clean(desc)[:300], " | ".join(refs)])

out = os.path.join(HERE, "nvd_refs.tsv")
with open(out, "w") as f:
    f.write("cve\tnvd_status\tcwe\tdescription\tcode_refs\n")
    for r in rows:
        f.write("\t".join(r) + "\n")
print(f"wrote {out}: {len(rows)} rows")
