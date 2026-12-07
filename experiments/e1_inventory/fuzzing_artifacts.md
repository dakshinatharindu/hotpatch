# Fuzzware / Hoedur artifact CVEs (reproducer-backed)

CVE lists read from the artifact repos via the GitHub API (file trees + detail
filenames) on 2026-12-04 — **not cloned**. The inventory only needs the IDs,
components and reproducer presence; actually replaying the `.bin` reproducers in
the emulators is a separate task (**T1.9**, which has its own ⚠ before pulling
and running the Docker images). Per CLAUDE.md these are **replayed only — never
fuzzed by us**; each promoted PoC records this provenance.

## Fuzzware experiments — `fuzzware-fuzzer/fuzzware-experiments` (~22 MB)
`03-fuzzing-new-targets/bug-details/` — 12 CVEs, each with a detail `.md`:

| CVE | project | component / bug |
|---|---|---|
| CVE-2020-10064 | Zephyr | 802.15.4 frame-size underflow |
| CVE-2020-10065 | Zephyr | BT hci_over_spi overflow |
| CVE-2020-10066 | Zephyr | BT hci_core error handling |
| CVE-2020-12140 | Contiki-NG | L2CAP frame size |
| CVE-2020-12141 | Contiki-NG | SNMP string decode |
| CVE-2021-3319 | Zephyr | 802.15.4 address validation (DATA frame) |
| CVE-2021-3320 | Zephyr | 802.15.4 ACK frame type confusion |
| CVE-2021-3321 | Zephyr | 802.15.4 header-size integer underflow |
| CVE-2021-3322 | Zephyr | 802.15.4 fragment reassembly single-frag crash |
| CVE-2021-3323 | Zephyr | 6LoWPAN uncompress IPHC header integer underflow |
| CVE-2021-3329 | Zephyr | BT host-layer HCI buflen handshake |
| CVE-2021-3330 | Zephyr | 802.15.4 fragment reassembly sorting |

(Also referenced in build scripts: HALucinator CVE-2019-9183, Contiki.)

## Hoedur experiments — `fuzzware-fuzzer/hoedur-experiments` (~34 MB)
38 unique CVEs; **20 ship a `.bin` reproducer** (✓). Superset of the Fuzzware 12.

| CVE | repro | project | component / bug (from detail filename) |
|---|---|---|---|
| CVE-2020-10064 | ✓ | Zephyr | 802.15.4 frame-size underflow |
| CVE-2020-10065 | ✓ | Zephyr | BT hci_over_spi overflow |
| CVE-2020-10066 | ✓ | Zephyr | BT hci_core error handling |
| CVE-2020-12140 | – | Contiki-NG | L2CAP frame size |
| CVE-2020-12141 | – | Contiki-NG | SNMP string decode |
| CVE-2021-3319 | ✓ | Zephyr | 802.15.4 address validation |
| CVE-2021-3320 | ✓ | Zephyr | 802.15.4 ACK frame type confusion |
| CVE-2021-3321 | ✓ | Zephyr | 802.15.4 header-size integer underflow |
| CVE-2021-3322 | ✓ | Zephyr | 802.15.4 fragment reassembly crash |
| CVE-2021-3323 | ✓ | Zephyr | 6LoWPAN IPHC integer underflow |
| CVE-2021-3329 | ✓ | Zephyr | BT HCI buflen handshake |
| CVE-2021-3330 | ✓ | Zephyr | 802.15.4 fragment reassembly sorting |
| CVE-2022-3806 | ✓ | Zephyr | BT HCI send_error double free |
| CVE-2022-39274 | ✓ | LoRaMac-node | ProcessRadioRxDone payload OOB |
| CVE-2022-41873 | ✓ | Zephyr | bt_l2cap_cid integer truncation OOB |
| CVE-2022-41972 | ✓ | Zephyr | bt_l2cap credit missing null check |
| CVE-2023-0359 | – | (verify) | ipv6 handle_ra_input null-ptr |
| CVE-2023-0397 | – | Zephyr | BT HCI le_read_buffer_size DoS |
| CVE-2023-1422 | – | Zephyr | BT HCI sent_cmd shared-ref race |
| CVE-2023-1423 | – | Zephyr | BT HCI isr invalid alloc null-ptr |
| CVE-2023-1901 | – | Zephyr | BT HCI send_sync dangling semaphore reuse |
| CVE-2023-1902 | – | Zephyr | BT HCI connection dangling state reuse |
| CVE-2023-23609 | – | Zephyr | bt_l2cap_sdu_length OOB |
| CVE-2023-24817 | ✓ | (verify) | detail .md in artifact |
| CVE-2023-24818 | ✓ | (verify) | — |
| CVE-2023-24819 | ✓ | (verify) | — |
| CVE-2023-24820 | ✓ | (verify) | — |
| CVE-2023-24821 | ✓ | (verify) | — |
| CVE-2023-24822 | ✓ | (verify) | — |
| CVE-2023-24823 | ✓ | (verify) | — |
| CVE-2023-24825 | ✓ | (verify) | — |
| CVE-2023-24826 | ✓ | (verify) | — |
| CVE-2023-28116 | – | (verify) | — |
| CVE-2023-29001 | – | (verify) | — |
| CVE-2023-31129 | ✓ | (verify) | — |
| CVE-2023-33973 | – | (verify) | — |
| CVE-2023-33974 | – | (verify) | — |
| CVE-2023-33975 | – | (verify) | — |

"(verify)" = the artifact has a reproducer/detail file but I did not open it this
pass; project/component resolved when the CVE is promoted to an entry (T1.9/T1.10).
The CVE-2023-248xx block looks like one target family (resolve together).

## Why this matters for F1
These are the **only source in the whole inventory that ships ready crash inputs**
(20 `.bin` reproducers). Everything else is hand-built-from-fix or described-only.
For the benchmark, the Zephyr 802.15.4 / 6LoWPAN / L2CAP integer-underflow bugs
(10064, 3321, 3323, 41873) are the closest in flavour to our MQTT/CoAP seeds and
are the top candidates to pull in via T1.9 + T1.10.
