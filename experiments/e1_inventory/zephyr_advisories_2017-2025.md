# Zephyr security advisories 2017–2025 (candidate pool)

Enumerated from `docs.zephyrproject.org/latest/security/vulnerabilities/<year>.html`
(fetched 2026-12-04). One line per CVE. **No commit SHAs are on these pages**
(fix references are PR numbers + release versions); SHAs are resolved with `gh`
only when a CVE is promoted to a benchmark entry. Advisory IDs are ZEPSEC/NCC-ZEP
for 2017–2020 and GHSA for 2021+.

This is the "Zephyr security pages" portion of the T1.3 candidate pool. CVEs here
that have a usable PoC path (a reproducer, or hand-buildable from the fix) are
promoted into `results/e1/inventory.csv`; the rest stay here as the pool.

Format: `CVE | component/function | bug | fix PR(s)+release | advisory`

## 2017 (3)
- CVE-2017-14199 | getaddrinfo() | buffer overflow | PR6158 (v1.11.0) | ZEPSEC-12
- CVE-2017-14201 | shell DNS command | stack-var misuse / UAF | PR13260 (v1.14.0) | ZEPSEC-17
- CVE-2017-14202 | shell | missing buffer bounds | PR13048 (v1.14.0) | ZEPSEC-18

## 2018 — no dedicated page (HTTP 404)
The FreeRTOS 2018 CVEs in our set (16524/16528/16603) are FreeRTOS+TCP, not Zephyr.

## 2019 (1)
- CVE-2019-9506 | Bluetooth BR/EDR key length (KNOB) | weak key negotiation | PR18702 (v1.14.0), PR18659 (v2.0.0) | ZEPSEC-20

## 2020 — enumerated via the AutoPatch/seed/fuzzing sources
In inventory.csv already: 10021, 10023, 10024, 10028, 10062, 10063 (AutoPatch/seeds)
and 10064, 10065, 10066 (Fuzzware/Hoedur). A full separate scrape of the 2020 page
is a small follow-up if we want the remaining 2020 entries.

## 2021 (19)
- CVE-2021-3319 | ieee802154_validate_frame | 802.15.4 omitted src/dst mishandled (DoS) | PR31908 (v2.5.0) | GHSA-94jg-2p6q-5364
- CVE-2021-3320 | 802.15.4 ACK frame | validated but not processed; type confusion | PR31908 | GHSA (no tracker on page)
- CVE-2021-3321 | 802.15.4 min fragment size | integer underflow | PR33453 (v2.4) | ZEPSEC-114
- CVE-2021-3323 | 6LoWPAN IPHC uncompress | integer underflow | PR31971 (v2.5.0) | GHSA-89j6-qpxf-pfpc
- CVE-2021-3430 | BLE LL conn param request | repeated LL_CONNECTION_PARAM_REQ -> assert | PR33272 (v2.6.0)/33369/33759 | GHSA-46h3-hjcq-2jjr
- CVE-2021-3431 | BLE LL_FEATURE_REQ | repeated req -> assert | PR33340 (v2.6.0)/33369 | GHSA-7548-5m6f-mqv9
- CVE-2021-3432 | BLE CONNECT_IND | invalid interval -> div-by-zero | PR33278 (v2.6.0)/33369 | GHSA-7364-p4wc-8mj4
- CVE-2021-3433 | BLE CONNECT_IND | invalid channel map -> deadlock | PR33278 (v2.6.0)/33369 | GHSA-3c2f-w4v6-qxrp
- CVE-2021-3434 | L2CAP le_ecred_conn_req() | stack buffer overflow | PR33305 (v2.6.0)/33419/33418 | GHSA-8w87-6rfp-cfrm
- CVE-2021-3435 | L2CAP le_ecred_conn_req() | information leak | PR33305 (v2.6.0)/33419/33418 | GHSA-xhg3-gvj6-4rqh
- CVE-2021-3436 | BT key distribution | duplicate bond overwrite | PR33266 (v2.6.0)/33432/33433/33718 | GHSA-j76f-35mc-4h63
- CVE-2021-3454 | L2CAP K-frame SDU length | truncated length -> assert | PR32588 (v2.6.0)/33513/33514; commit 0ba9437 | GHSA-fx88-6c29-vrp3
- CVE-2021-3455 | Enhanced ATT over L2CAP | disconnect after invalid ATT -> freeze | PR35597 (v2.6.0)/36104/36105 | GHSA-7g38-3x9v-v7vp
- CVE-2021-3510 | JSON decoder arr_parse | array-of-arrays length at wrong offset | PR36340 (v2.7.0)/37816 | GHSA-289f-7mw3-2qf4
- CVE-2021-3581 | BT HCI SCAN_RSP | missing HCI length check -> overflow (RCE) | PR35935 (v2.6.0)/35984/35985 | GHSA-8q65-5gqf-fmw5
- CVE-2021-3625 | USB DFU DNLOAD | buffer overflow | PR36694 (v2.6.0) | GHSA-c3gr-hgvr-f363
- CVE-2021-3835 | USB device class | buffer overflow | PR42093 (v3.0.0)/42167 | GHSA-fm6v-8625-99jf
- CVE-2021-3861 | RNDIS USB device class | buffer overflow | PR39725 (v3.0.0) | GHSA-hvfp-w4h8-gxvj
- CVE-2021-3966 | USB Bluetooth ACL read callback | buffer overflow | PR42093 (v3.0.0)/42167 | GHSA-hfxq-3w6x-fv2m
(CVE-2021-3322, 3329, 3330 are 802.15.4 CVEs with Hoedur/Fuzzware reproducers; see fuzzing_artifacts.md and inventory.csv.)

## 2022 (7)
- CVE-2022-0553 | (unnamed) | firmware image retrievable unencrypted | PR42424 (v3.0.0) | GHSA-wrj2-9vj9-rrcp
- CVE-2022-1041 | BT Mesh provisioning | OOB write during provisioning | PR45136 (v3.1.0)/45188/45187 | GHSA-p449-9hv9-pj38
- CVE-2022-1042 | BT Mesh provisioning | OOB write during provisioning | PR45066 (v3.1.0)/45135/45134 | GHSA-j7v7-w73r-mm5x
- CVE-2022-1841 | tcp_flags | OOB write in tcp_flags | PR45796 (v3.1.0) | GHSA-5c3j-p8cr-2pgh
- CVE-2022-2741 | can | crafted CAN frame -> DoS | PR47903 (v3.2.0)/47957/47958/47959 | GHSA-hx5v-j59q-c3j8
- CVE-2022-2993 | bt host key validation | wrong key validation check | PR48733 (v3.2.0) | GHSA-3286-jgjx-8cvr
- CVE-2022-3806 | le_read_buffer_size_complete() | DoS from invalid init | no-pr | GHSA-w525-fm68-ppq3 (Hoedur reproducer)

## 2023 (25)
- CVE-2023-0396 | BT HCI | buffer overreads | no-pr | GHSA-8rpp-6vxq-pqg3
- CVE-2023-0397 | le_read_buffer_size_complete() | DoS from invalid init | PR54905 (v3.3.0)/55024/55023/55022 | GHSA-wc2h-h868-q7hj (Hoedur reproducer)
- CVE-2023-0779 | net: shell | improper input validation | PR54371 (v3.3.0)/54380/54381 | GHSA-9xj8-6989-r549
- CVE-2023-1901 | HCI send_sync | dangling semaphore reuse | PR56709 (v3.4.0) | GHSA-xvvm-8mcm-9cq3 (Hoedur)
- CVE-2023-1902 | HCI connection creation | dangling state reuse | PR56709 (v3.4.0) | GHSA-fx9g-8fr2-q899 (Hoedur)
- CVE-2023-3725 | CANbus subsystem | potential buffer overflow | PR61502 (v3.5.0)/61518/61517/61516 | GHSA-2g3m-p6c7-8rr3
- CVE-2023-4257 | WiFi shell | unchecked input length -> overflow | PR"605377"(main, sic)/61383 | GHSA-853q-q69w-gf5j
- CVE-2023-4258 | bt mesh provisionee | provisioning protocol flaw | PR59467 (v3.5.0)/60078/60079 | GHSA-m34c-cp63-rwh7
- CVE-2023-4259 | eS-WiFi driver | buffer overflow | PR63074/63750 (v3.5.0) | GHSA-gghm-c696-f4j4
- CVE-2023-4260 | FS subsystem | off-by-one buffer overflow | PR63079 (v3.5.0) | GHSA-gj27-862r-55wh
- CVE-2023-4262 | (none) | false positive after analysis | no-pr | (no GHSA)
- CVE-2023-4263 | IEEE 802.15.4 nRF driver | potential buffer overflow | PR60528 (v3.5.0)/61384/61216 | GHSA-rf6q-rhhp-pqhf
- CVE-2023-4264 | Bluetooth subsystem | potential buffer overflows | PR58834/60465/61845 (v3.5.0)/61385 | GHSA-rgx6-3w4j-gf5j
- CVE-2023-4265 | USB | two potential buffer overflows | PR59157/59018 (v3.4.0) | GHSA-4vgv-5r6q-r6xh
- CVE-2023-4424 | bt hci | DoS + possible RCE | PR61651 (v3.5.0)/61696/61695/61694 | GHSA-j4qm-xgpf-qjw3
- CVE-2023-5055 | L2CAP le_ecred_reconf_req() | stack buffer overflow | PR62381 (v3.5.0) | GHSA-wr8r-7f8x-24jj
- CVE-2023-5139 | STM32 Crypto driver | potential buffer overflow | PR61839 (v3.5.0) | GHSA-rhrc-pcxp-4453
- CVE-2023-5184 | IPM driver | signed/unsigned conv + overflow | PR63069 (v3.5.0) | GHSA-8x3p-q3r5-xh9g
- CVE-2023-5563 | SJA1000 CAN driver | k_sleep() in IRQ context | PR63713 (v3.5.0)/63718/63717 | GHSA-98mc-rj7w-7rpv
- CVE-2023-5753 | Bluetooth subsystem | overflow when asserts disabled | PR63605 (v3.5.0) | GHSA-hmpr-px56-rvww
- CVE-2023-5779 | remove_rx_filter (CAN drivers) | OOB access | PR64399 (v3.6.0)/64416/64415/64427/64431 | GHSA-7cmj-963q-jj47
- CVE-2023-6249 | esp32_ipm_send | signed->unsigned overflow | PR65546 (v3.6.0) | GHSA-32f5-3p9h-2rqc
- CVE-2023-6749 | settings shell | unchecked input -> overflow | PR66451 (v3.6.0)/66584 | GHSA-757h-rw37-66hw
- CVE-2023-6881 | fuse file system | potential buffer overflow | PR66592 (v3.6.0) | GHSA-mh67-4h3q-p437
- CVE-2023-7060 | IP packet handling | missing security control | PR66645 (v3.6.0)/66739/66738/66887 | GHSA-fjc8-223c-qgqr
(CVE-2023-1422, 1423, 23609, and the CVE-2023-248xx block have Hoedur reproducers; see fuzzing_artifacts.md.)

## 2024 (16)
- CVE-2024-1638 | BT characteristic LESC | LESC requirement not enforced | PR69170 (v3.6.0) | GHSA-p6f3-f63q-5mc2
- CVE-2024-3077 | gatt_find_info_rsp | integer underflow; malformed GATT crash | PR69396 (v3.7.0) | GHSA-gmfv-4vfh-2mh8
- CVE-2024-3332 | Bluetooth LE | null-ptr deref DoS | PR71030 (v3.7.0) | GHSA-jmr9-xw2v-5vf4
- CVE-2024-4785 | LL_CONNECTION_UPDATE_IND | missing check -> div-by-zero | PR72608 (v3.7.0) | GHSA-xcr5-5g98-mchp
- CVE-2024-5754 | BT encryption (host) | encryption procedure flaw | PR"7395"(main, sic)/74124/74123/74122 | GHSA-gvv5-66hw-5qrc
- CVE-2024-5931 | bap_broadcast_assistant | unchecked user input | PR74062 (v3.7.0)/77966 | GHSA-r8h3-64gp-wv7f
- CVE-2024-6135 | BT Classic | missing buffer length checks | PR74283 (v3.7.0)/77964 | GHSA-2mp4-4g6f-cqcx
- CVE-2024-6137 | get_att_search_list (SDP) | OOB access in SDP attr search | PR75575 (v3.7.0) | GHSA-pm38-7g85-cf4f
- CVE-2024-6258 | rfcomm_handle_data | missing net_buf length checks | PR74640 (v3.7.0) | GHSA-7833-fcpm-3ggm
- CVE-2024-6259 | HCI adv_ext_report | improper discarding | PR74639 (v3.7.0)/77960 | GHSA-p5j7-v26w-wmcp
- CVE-2024-6442 | Bluetooth ASCS | unchecked response-buffer tailroom | PR74976 (v3.7.0)/77958 | GHSA-m22j-ccg7-4v4h
- CVE-2024-6443 | utf8_trunc | OOB read | PR74949 (v3.7.0)/78286 | GHSA-gg46-3rh2-v765
- CVE-2024-6444 | Bluetooth OTS | missing buffer length check | PR74944 (v3.7.0)/77954 | GHSA-qj4r-chj6-h7qp
- CVE-2024-8798 | BT classic AVDTP | missing buffer length check | PR77969 (v4.0.0)/78409 | GHSA-r7pm-f93f-f7fp
- CVE-2024-10395 | net http_server | buffer under-read in content-type lookup | PR80396 (v4.0.0) | GHSA-hfww-j92m-x8fv
- CVE-2024-11263 | arch riscv userspace (RISCV_GP) | rogue thread corrupts gp register | PR81155 (v4.0.0)/81370 | GHSA-jjf3-7x72-pqm9

## 2025 (14)
- CVE-2025-1673 | dns_validate_msg | OOB read on DNS packet without payload | PR82072 (v4.1.0)/82289/82288 | GHSA-jjhx-rrh4-j8mx
- CVE-2025-1674 | DNS answer unpacking | OOB reads from malformed DNS | PR82072 (v4.1.0)/82289/82288 | GHSA-x975-8pgf-qh66
- CVE-2025-1675 | dns_copy_qname | memcpy from untrusted field w/o bounds | PR82072 (v4.1.0)/82289/82288 | GHSA-2m84-5hfw-m8v4
- CVE-2025-2962 | dns_copy_qname | infinite loop DoS | PR87753 (v4.2.0)/87925/87949 | GHSA-2qp5-c2vq-g2ww
- CVE-2025-7403 | bt_conn_tx_processor | use-after-free write | PR90975 (v4.2.0) | GHSA-9r46-cqqw-6j2j
- CVE-2025-9408 | Cortex-M syscall entry | race -> userspace priv-esc | PR95101 (v4.3.0)/+many | GHSA-3r6j-5mp3-75wr
- CVE-2025-9557 | BT Mesh gen_prov_cont | OOB write (RCE) | PR95061 (v4.3.0)/97518/97517 | GHSA-r3j3-c5v7-2ppf
- CVE-2025-9558 | BT Mesh gen_prov_start | unvalidated copy -> OOB write | PR95064 (v4.3.0)/97520/97519 | GHSA-8wvr-688x-68vr
- CVE-2025-10456 | BLE fixed channels (SMP/ATT) | forced disallowed disconnects | PR93576 (v4.2.0)/100474 | GHSA-hcc8-3qr7-c9m8
- CVE-2025-10457 | BLE le_conn_rsp | responses accepted w/o request | PR94080 (v4.2.0) | GHSA-xqj6-vh76-2vv8
- CVE-2025-10458 | BLE le_conn_rsp | CID/MTU/MPS not sanitized | PR93174 (v4.2.0) | GHSA-vmww-237q-2fwp
- CVE-2025-12035 | bt_br_acl_recv (BR/EDR L2CAP) | integer overflow in inbound L2CAP | PR97370 (v4.3.0) | GHSA-p793-3456-h7w3
- CVE-2025-12890 | BT peripheral connection request | malformed request crashes peripheral | PR89955 (v4.2.0) | GHSA-8hrf-pfww-83v9
- CVE-2025-12899 | net icmp | IPv4 ICMP type 128 misclassified -> OOB read | PR98780 (v4.3.0)/98983/98984/98985 | GHSA-c2vg-hj83-c2vg

## Totals
2017:3, 2018:0(404), 2019:1, 2021:19, 2022:7, 2023:25, 2024:16, 2025:14 = **85**
(plus the 2020 set tracked via AutoPatch/seeds/fuzzing). Theme: heavy Bluetooth
(host/LL/L2CAP/mesh), 802.15.4/6LoWPAN, USB, CAN, and a clear recent DNS-parser
cluster (2025-1673/74/75/2962) and L2CAP integer-overflow (2025-12035) — good
day-zero candidates close to our MQTT/CoAP parser seeds.
