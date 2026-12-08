#!/usr/bin/env python3
"""T1.4 step 1: fetch the NVD record of every CVE in a csv with a `cve` column
(default: the inventory; raw JSON, untrusted data).

Used only to find each CVE's fix reference (patch commit / PR / advisory).
Output: third_party/e5-refs/nvd/<CVE>.json  (git-ignored, re-fetchable).
NVD's keyless limit is 5 requests per 30 s, so we sleep 6.5 s between calls.

    python3 -I experiments/e5_hwstate/fetch_nvd.py [results/e1/inventory.csv]
"""
import csv, os, re, sys, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
INV = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "results/e1/inventory.csv")
OUT = os.path.join(ROOT, "third_party/e5-refs/nvd")
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"

os.makedirs(OUT, exist_ok=True)
cves = []
for row in csv.DictReader(open(INV)):
    cve = re.sub(r"_\d+$", "", row["cve"])      # CVE-2018-16528_1 -> CVE-2018-16528
    if cve not in cves:
        cves.append(cve)

for i, cve in enumerate(cves):
    dst = os.path.join(OUT, cve + ".json")
    if os.path.exists(dst) and os.path.getsize(dst) > 0:
        continue
    req = urllib.request.Request(URL.format(cve), headers={"User-Agent": "research-client"})
    for attempt in range(3):
        try:
            data = urllib.request.urlopen(req, timeout=60).read()
            open(dst, "wb").write(data)
            print(f"[{i+1}/{len(cves)}] {cve} ok ({len(data)} B)", flush=True)
            break
        except Exception as e:  # 403/503 = rate limited; back off
            print(f"[{i+1}/{len(cves)}] {cve} attempt {attempt+1}: {e}", flush=True)
            time.sleep(30)
    time.sleep(6.5)
print("done:", len(cves), "CVEs")
