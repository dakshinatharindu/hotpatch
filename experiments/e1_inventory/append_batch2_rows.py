#!/usr/bin/env python3
"""T1.3 batch-2: emit the reproducer-backed (Hoedur/Fuzzware) rows and the
curated Zephyr-advisory network/parser candidate rows for inventory.csv.

Rule for being in inventory.csv (vs the enumeration in the .md files): the CVE
has a usable PoC path -- a published reproducer, or hand-buildable from the fix
-- or it is in the AutoPatch/RapidPatch sets. The full Zephyr-advisory pool
(no PoC path) stays in zephyr_advisories_2017-2025.md.

All new rows: vuln_commit/fix_commit=unknown (resolved via gh when promoted to an
entry, as the seeds were), crash_signal=unknown, status=partial. CWE is inferred
from the bug wording only where standard; never an invented hash/PR/date.

Prints CSV rows to stdout. Appended once to results/e1/inventory.csv on
2026-12-04 -- do not re-run blindly (it would duplicate rows).
"""
import csv, sys

HDR = ["cve","project","component","bug_class","vuln_commit","fix_commit",
       "fix_release","poc_source","poc_format","crash_signal","in_sets",
       "status","notes"]

# (cve, project, component, bug_class, fix_release, in_sets, poc_source,
#  poc_format, notes)   -- vuln/fix commit=unknown, crash_signal=unknown,
#  status=partial for all.
ROWS = [
 # --- Fuzzware + Hoedur reproducer-backed (fuzzing artifacts, replay only) ---
 ("CVE-2020-10064","zephyr","net 802.15.4 ieee802154 frame","CWE-191 integer underflow (frame size)","unknown","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","Fuzzware/Hoedur reproducer"),
 ("CVE-2020-10065","zephyr","bt hci_over_spi","CWE-787 overflow","unknown","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","Fuzzware/Hoedur reproducer"),
 ("CVE-2020-10066","zephyr","bt hci_core","error-handling bug","unknown","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","Fuzzware/Hoedur reproducer"),
 ("CVE-2020-12140","contiki-ng","ble l2cap","frame-size bug","unknown","fuzzware,hoedur","hoedur-artifact+fuzzware","none(detail-only)","no .bin in Hoedur; Fuzzware bug-details"),
 ("CVE-2020-12141","contiki-ng","snmp string decode","CWE-125 OOB read","unknown","fuzzware,hoedur","hoedur-artifact+fuzzware","none(detail-only)","no .bin in Hoedur"),
 ("CVE-2021-3319","zephyr","net 802.15.4 ieee802154_validate_frame","CWE-20 addr validation (DoS)","v2.5.0","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","PR31908; GHSA-94jg-2p6q-5364"),
 ("CVE-2021-3320","zephyr","net 802.15.4 ACK frame","type confusion","unknown","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","PR31908"),
 ("CVE-2021-3321","zephyr","net 802.15.4 header size","CWE-191 integer underflow","v2.4","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","PR33453; ZEPSEC-114; close to CoAP-seed flavour"),
 ("CVE-2021-3322","zephyr","net 802.15.4 fragment reassembly","single-frag crash (DoS)","unknown","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","Fuzzware/Hoedur reproducer"),
 ("CVE-2021-3323","zephyr","net 6LoWPAN IPHC uncompress","CWE-191 integer underflow","v2.5.0","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","PR31971; GHSA-89j6-qpxf-pfpc"),
 ("CVE-2021-3329","zephyr","bt host HCI buflen handshake","buflen check bug","unknown","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","Fuzzware/Hoedur reproducer"),
 ("CVE-2021-3330","zephyr","net 802.15.4 fragment reassembly sorting","reassembly bug","unknown","fuzzware,hoedur,zephyr","hoedur-repro+fuzzware","emulator-input(.bin)","Fuzzware/Hoedur reproducer"),
 ("CVE-2022-3806","zephyr","bt hci send_error","CWE-415 double free","unknown","hoedur,zephyr","hoedur-repro","emulator-input(.bin)","Zephyr 2022 page; GHSA-w525-fm68-ppq3"),
 ("CVE-2022-39274","loramac-node","ProcessRadioRxDone","CWE-787 payload OOB","unknown","hoedur","hoedur-repro","emulator-input(.bin)","LoRaMac-node (not Zephyr)"),
 ("CVE-2022-41873","zephyr","bt_l2cap_cid","CWE-197/787 integer truncation OOB","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; close to CoAP-seed flavour"),
 ("CVE-2022-41972","zephyr","bt_l2cap credit","CWE-476 missing null check","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer"),
 ("CVE-2023-0359","verify","ipv6 handle_ra_input","CWE-476 null-ptr","unknown","hoedur","hoedur-artifact","none(detail-only)","project verify (handle_ra_input)"),
 ("CVE-2023-0397","zephyr","bt hci le_read_buffer_size","DoS invalid init","v3.3.0","hoedur,zephyr","hoedur-artifact","none(detail-only)","PR54905; GHSA-wc2h-h868-q7hj"),
 ("CVE-2023-1422","zephyr","bt hci sent_cmd","CWE-362 shared-ref race","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md"),
 ("CVE-2023-1423","zephyr","bt hci isr","CWE-476 invalid alloc null-ptr","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md"),
 ("CVE-2023-1901","zephyr","bt hci send_sync","CWE-416 dangling semaphore reuse","v3.4.0","hoedur,zephyr","hoedur-artifact","none(detail-only)","PR56709"),
 ("CVE-2023-1902","zephyr","bt hci connection creation","CWE-416 dangling state reuse","v3.4.0","hoedur,zephyr","hoedur-artifact","none(detail-only)","PR56709"),
 ("CVE-2023-23609","zephyr","bt_l2cap_sdu_length","CWE-787 OOB","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md"),
 ("CVE-2023-24817","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; CVE-2023-248xx family, verify"),
 ("CVE-2023-24818","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-24819","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-24820","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-24821","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-24822","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-24823","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-24825","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-24826","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; 248xx family, verify"),
 ("CVE-2023-28116","verify","unknown","unknown","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md; verify"),
 ("CVE-2023-29001","verify","unknown","unknown","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md; verify"),
 ("CVE-2023-31129","verify","unknown","unknown","unknown","hoedur","hoedur-repro","emulator-input(.bin)","Hoedur reproducer; verify"),
 ("CVE-2023-33973","verify","unknown","unknown","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md; verify"),
 ("CVE-2023-33974","verify","unknown","unknown","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md; verify"),
 ("CVE-2023-33975","verify","unknown","unknown","unknown","hoedur","hoedur-artifact","none(detail-only)","Hoedur detail .md; verify"),
 # --- curated Zephyr-advisory candidates (no reproducer; hand-buildable) ---
 ("CVE-2017-14199","zephyr","net getaddrinfo()","CWE-120 buffer overflow","v1.11.0","zephyr","planned hand-built-from-fix","none","PR6158; ZEPSEC-12; classic parser"),
 ("CVE-2022-1841","zephyr","net tcp_flags","CWE-787 OOB write","v3.1.0","zephyr","planned hand-built-from-fix","none","PR45796; GHSA-5c3j-p8cr-2pgh"),
 ("CVE-2023-7060","zephyr","net IP packet handling","CWE-20 missing security control","v3.6.0","zephyr","planned hand-built-from-fix","none","PR66645"),
 ("CVE-2024-3077","zephyr","bt gatt_find_info_rsp","CWE-191 integer underflow","v3.7.0","zephyr","planned hand-built-from-fix","none","PR69396; malformed GATT"),
 ("CVE-2024-10395","zephyr","net http_server","CWE-125 buffer under-read","v4.0.0","zephyr","planned hand-built-from-fix","none","PR80396"),
 ("CVE-2025-1673","zephyr","net dns_validate_msg","CWE-125 OOB read","v4.1.0","zephyr","planned hand-built-from-fix","none","PR82072; DNS parser cluster"),
 ("CVE-2025-1674","zephyr","net DNS answer unpack","CWE-125 OOB read","v4.1.0","zephyr","planned hand-built-from-fix","none","PR82072"),
 ("CVE-2025-1675","zephyr","net dns_copy_qname","CWE-125 OOB (memcpy)","v4.1.0","zephyr","planned hand-built-from-fix","none","PR82072"),
 ("CVE-2025-2962","zephyr","net dns_copy_qname","CWE-835 infinite loop DoS","v4.2.0","zephyr","planned hand-built-from-fix","none","PR87753; mirrors CoAP-seed DoS"),
 ("CVE-2025-12035","zephyr","bt_br_acl_recv L2CAP","CWE-190 integer overflow","v4.3.0","zephyr","planned hand-built-from-fix","none","PR97370; mirrors CoAP-seed int-overflow"),
 ("CVE-2025-12899","zephyr","net icmp IPv4","CWE-125 OOB read","v4.3.0","zephyr","planned hand-built-from-fix","none","PR98780"),
]

w = csv.writer(sys.stdout, lineterminator="\n")
for (cve, project, comp, bug, rel, sets, poc, fmt, notes) in ROWS:
    w.writerow([cve, project, comp, bug, "unknown", "unknown", rel,
                poc, fmt, "unknown", sets, "partial", notes])
