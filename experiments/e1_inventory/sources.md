# T1.3 CVE inventory — sources and search notes

The master list is `results/e1/inventory.csv`. This file records where each row
came from, what was verified upstream, and what is still pending. Per CLAUDE.md:
**no invented commit hashes, dates or PoCs** — unresolved fields are `unknown`
with a note on what was searched.

## Batch 1 (2026-12-04): what this pass covers

Rows assembled from the **locally cloned artifacts** plus upstream verification:

- **AutoPatch public set (13 CVEs)** — enumerated from
  `third_party/AutoPatch/Testcases/CVE Dataset/` (reproduced by
  `collect_candidates.sh`). Components read from each `patchedFunc.c` header
  (AutoPatch ships only patched-function excerpts — confirmed; several are
  stubs). Projects: mbed TLS (2017-2784), FreeRTOS+TCP / Secure Sockets
  (2018-16524, 16528×2, 16603), Zephyr (2020-10021/23/24/28 + the two seeds),
  picoTCP / AMNESIA:33 (2020-17443, 17445).
- **RapidPatch artifact extras** — `CVE-2020-10070` and `CVE-2020-10071`
  surfaced from `third_party/RapidPatch/Toolchain/test-files/README.md`. Both
  are Zephyr MQTT, fixed in the **same PR #23821** as seed 10062:
  - 10070 = `mqtt_rx.c : mqtt_read_message_chunk` (commit 0b39cbf3c01d) — this
    is the **downstream OOB-write sink of 10062** (the 32-bit memory corruption
    our 10062 notes flagged via the Muench effect). Pairing 10062+10070 should
    give the full crash on a 32-bit/board build.
  - 10071 = `mqtt_decoder.c : publish_decode` (commit 989c4713ba42).

### Verified upstream this pass

- Zephyr 2020 advisory page (docs.zephyrproject.org/.../2020.html) → fix PRs and
  advisory IDs (ZEPSEC / NCC-ZEP) for 10021/23/24/28/62/63.
- Fix PRs resolved to commit SHAs via `gh api .../pulls/<N>/commits`:
  - 10021 PR#23240 → 2ba886a1c44a (+57d1118 LBA check)
  - 10023 PR#23304 → 1c181ae51bb1 (v2.2.0); PR#23646 → abba6d77 (v1.14.2)
  - 10024 PR#23323 → c64bd9f179ab  (ARM aarch32, **not ARC** — corrects an
    earlier guess from the AutoPatch `do_syscall` excerpt)
  - 10028 PR#23308 → gpio ed74a4a7b37c / kscan 0401a29ac076
  - 10062/10070/10071 PR#23821 → 11b7a37d / 0b39cbf / 989c4713
  - 10063 PR#24435 → c2f28d79 (PR branch) == e6204a982ec7 (merged to main)
- **Caveat:** the SHAs above are the **PR-branch** commits. Zephyr rebase-merges,
  so the main-branch SHA can differ (as seen for the seeds: 11b7a37d→1ad165a62d20,
  c2f28d79→e6204a982ec7). The exact vuln/fix main SHAs are resolved when a CVE is
  promoted to a benchmark entry (T1.10), the same way the seeds were.

### Not resolved this pass (recorded `unknown`)

- mbed TLS 2017-2784: advisory 2017-01 + TALOS-2017-0274 give fixed releases
  (1.3.19 / 2.1.7 / 2.4.2) and a crafted-x509 description, no commit/PoC file.
- FreeRTOS 2018-16524 / 16528 / 16603: Zimperium zLabs 2018; fixed in Amazon
  FreeRTOS v1.3.2; no fix commit or PoC surfaced. 16528's component is disputed
  (FreeRTOS+TCP vs Secure Sockets) across sources.
- picoTCP 2020-17443 / 17445: AMNESIA:33 (CISA ICSA-20-343-01); picoTCP 1.7.0
  affected; fix commit not resolved (upstream repo tass-belgium/picotcp).

## PoC availability so far (the F1 question)

No packaged crash input exists for any of these; the signal is:

| source of a usable input | CVEs |
|---|---|
| hand-built from the fix (done) | 10062, 10063 |
| RapidPatch trigger / demo bytes | 10062, 10063, 10021 (USB MSC), 17445 (destopt) |
| described only, no input file | 2017-2784 (Talos x509), 16524/16528/16603, 17443 |
| none found | 10023, 10024, 10028, 10070, 10071 |

Early read for F1: for the seed-adjacent Zephyr/MQTT/CoAP CVEs we can build inputs
from the fix; for the syscall/driver CVEs (10024/10028) there is no isolated-parser
crash signal (cf. the 10063 finding in T1.2) — they likely need the full stack.

## Batch 2 (pending — needs your OK on downloads)

These are the remaining sets the task calls for; each needs a fetch/clone I have
not done:

1. **RapidPatch's full ~62-CVE set.** Only in the paper (USENIX Sec '22), not the
   artifact. Plan: fetch the paper's vulnerability table. ⚠ confirm before I pull
   a large PDF / parse a 62-row table (risk of transcription error — I would
   verify each fix upstream before use).
2. **Zephyr security advisories 2017–2025.** Public HTML, one page per year
   (docs.zephyrproject.org/latest/security/vulnerabilities/). No clone needed;
   this is a scrape + per-CVE upstream verification — a sizeable sub-batch.
3. **Fuzzware and Hoedur artifacts.** Their reproducer CVE sets need the artifact
   repos. ⚠ I will `git ls-remote` / check sizes and ask before cloning (CLAUDE.md:
   ask before large downloads; third-party code stays untrusted data).

Recommended order for batch 2: Zephyr all-years (cheap, same project as seeds) →
RapidPatch-62 table → Fuzzware/Hoedur (most effort, deferred; see also T1.9).

---

## Batch 2 (done 2026-12-04)

Inventory grew from 15 to **64 rows**. New structure: `inventory.csv` holds every
candidate with a **usable PoC path** (a reproducer, hand-buildable from the fix,
or an AutoPatch/RapidPatch demo); the **full Zephyr-advisory pool** (candidates
without a PoC path) is enumerated one-line-per-CVE in
`zephyr_advisories_2017-2025.md`; the fuzzing-artifact sets are detailed in
`fuzzing_artifacts.md`.

**Sources completed this pass:**
- **Fuzzware / Hoedur artifacts** — read the CVE lists + reproducer presence via
  the GitHub API (no clone; repos ~22 MB / ~34 MB). Fuzzware 12, Hoedur 38 (20
  with `.bin` reproducers). All added to `inventory.csv` (replay only — T1.9).
  **These are the only ready crash inputs in the whole inventory (24 `.bin`).**
- **Zephyr advisories 2017–2025** — scraped every year page (2018 has no page;
  2020 covered via the AutoPatch/seed/fuzzing rows). ~85 CVEs enumerated in
  `zephyr_advisories_2017-2025.md`; 11 network/parser candidates promoted to
  `inventory.csv` (DNS cluster 2025-1673/74/75/2962, L2CAP int-overflow
  2025-12035, tcp_flags 2022-1841, http_server 2024-10395, getaddrinfo
  2017-14199, etc. — the ones closest to the MQTT/CoAP seeds).

**Still open — RapidPatch's full ~62-CVE set.** Not in the artifact (only the
3 demos 10062/10063/10021 + a few eBPF examples) and the paper's table did not
surface in search. It lives in the paper PDF
(`usenix.org/system/files/usenixsecurity22-he-yi.pdf`); AutoPatch states it reused
these 62. The 62 are drawn from the same NVD pool (Zephyr/FreeRTOS/picoTCP/mbedTLS)
we have largely enumerated, so the marginal gain is modest. **Deferred** — say the
word and I'll fetch the PDF and transcribe its table (then verify each upstream).

**PoC-availability (the F1 answer, 64 rows):**
- 2 complete+verified entries (the seeds, hand-built).
- 24 with a published `.bin` reproducer (Fuzzware/Hoedur) — replay to get bytes.
- 12 planned hand-built-from-fix (curated Zephyr parser candidates).
- ~26 with no PoC path yet (described-only or detail-not-opened).
Read: ready crash inputs cluster entirely in the Fuzzware/Hoedur 802.15.4 / BT /
6LoWPAN set; the rest need building from the fix (as the seeds show is feasible
for parser bugs).

**Caveat (unchanged):** all new fix references are PR numbers / releases — the
pages carry no commit SHAs. Exact vuln/fix main-branch SHAs are resolved with
`gh` when a CVE is promoted to a benchmark entry (T1.10), as done for the seeds.
Rows with `project=verify` are Hoedur CVEs whose project/component I did not
confirm this pass.
