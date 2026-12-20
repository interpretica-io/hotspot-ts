# Requirements register

Sources: U = the user's request (the snooper of rdkcentral/hotspot, three
local fix branches, a production-level suite), R = RFC (2131, 2132,
3046, 791), E = ETSI EN 303 645, K = finding (findings-intake.md), D =
derived, A = assumption (open-questions.md).

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-HOST-1 | skill baseline | No password hash in /etc/passwd, no account without a password on the IUT agent | security | medium | verifiable | host-baseline/accounts |
| REQ-HOST-2 | skill baseline | One UID 0 account; every owner of a file under the roots exists | security | medium | verifiable | host-baseline/account_integrity |
| REQ-HOST-3 | skill baseline | No world-writable or unexpected setuid file under /etc, /usr/bin, /usr/sbin | security | medium | verifiable | host-baseline/fs_perm |
| REQ-HOST-4 | skill baseline | Every process whose real and effective UIDs differ is on the allow-list | security | low | verifiable | host-baseline/proc_owners |
| REQ-DEP-1 | U, D | The build set holds the four snooper builds and the list of commits they were built from, executable and not writable by group or others | installability | medium | verifiable | deployment/install_manifest |
| REQ-DEP-2 | U, D | With the rule of service_gre.sh, the snooper binds its queue, registers RejectAssociatedClient on rbus, takes a subscription to it, and runs with no memory error | functional | high | verifiable | deployment/dut_up |
| REQ-RLY-1 | R 3046 2.0, U | A client message passes with one option 82 of the snooper: the circuit ID of the SSID and the chaddr as remote ID, with its other options and an END | functional | high | verifiable | relay/exchange |
| REQ-RLY-2 | R 3046 2.2 | A server reply passes with option 82 removed and its other options and END intact | functional | high | verifiable | relay/exchange |
| REQ-RLY-3 | R 3046 2.1, D | Option 82 that a client wrote never passes, wherever it is in the message | security | high | verifiable | relay/client_option82 |
| REQ-RLY-4 | R 791, K F-8 | A packet the snooper changed has the IP total length of its new size, in network byte order | functional | high | verifiable in the lab only through a raw socket (D-1) | relay/ip_length |
| REQ-HN-1 | R 2132 3.14, K F-1 | A hostname option of any length 0 to 255 causes no memory error, and the Discover passes whole with its option 82 | robustness | high | verifiable | hostname/host_name |
| REQ-HN-2 | D, K F-1 | The client list keeps the first 63 bytes of the hostname | functional | low | verifiable | hostname/host_name |
| REQ-OPT-1 | D, K F-2 | No walk over the options of a message reads or writes outside the packet, for any message up to the largest the snooper takes | robustness | high | verifiable | options/remove_walk |
| REQ-OPT-2 | D, K F-4 | A relayed message carries no byte of an earlier packet | security | medium | verifiable | options/stale_walk |
| REQ-OPT-3 | D, K F-5 | A UDP packet too short for a DHCP message passes as it was sent | robustness | medium | verifiable | options/short_packet |
| REQ-AV-1 | E 5.9, D | After any message of a client, the snooper still runs and relays the next Discover | reliability | high | verifiable | options/remove_walk (every iteration) |
| REQ-AV-2 | E 5.9, D, K F-10 | A client that sends faster than the snooper handles packets does not end the snooper; it relays the next Discover with its option 82 | reliability | high | verifiable: the kernel counts the drops (D-18) | relay/burst |
| REQ-ST-1 | D, K F-3 | Only the client whose frame carries a chaddr can start the disconnection of that address | security | high | verifiable | state/chaddr_spoof |
| REQ-ST-2 | D, K F-6 | The snooper keeps no client state for an address that sent no frame | robustness | medium | verifiable | state/chaddr_flood |
| REQ-ST-3 | D, K F-9 | A client that got a lease is not disconnected when it renews it | functional | high | assumption A-1 (the meaning of 172.20.20.20) | state/lease_renew |
| REQ-ST-4 | U (product design) | A client whose DHCP exchange stalls for 3 s is reported to OneWifi with its VAP index | functional | medium | verifiable | the controls of state/chaddr_spoof and state/lease_renew |
| REQ-LOG-1 | D | The snooper's log never holds data a client did not send | privacy | low | excluded: the log file is not checked (D-10) | - |
| REQ-CFG-1 | D | A change of the circuit IDs through sysevent applies to the next message | functional | low | excluded: sysevent is stubbed (D-10) | - |
