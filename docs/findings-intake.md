# Findings intake

Inputs: the user's request with five fix branches of the hotspot clone
(F-1..F-6), and what the suite found while it was written (F-7..F-9). No
issue tracker export and no static analyzer report were provided: the
suite was built without them. Every result below was measured on
lasirena with the builds of D-11 (develop 39c772c and the fixed merge).

| ID | Code (develop 39c772c) | CWE | Requirement | Test | Upstream (vuln) | Fixed | Status |
|---|---|---|---|---|---|---|---|
| F-1 | snoop_addRelayAgentOptions: `memcpy_s(host_str, 64, ..., len)` and `host_str[len] = '\0'` | CWE-193, CWE-787 | REQ-HN-1, REQ-HN-2 | hostname/host_name | len 64: ASan stack-buffer-overflow WRITE in snoop_addRelayAgentOptions (exit 1); len 65 and 255: safec error 406, the Discover passes with no DHCP payload; len 0, 1, 63: whole, option 82 added | every length passes whole with option 82; host_str is the first 63 bytes | confirmed; fix aob/snoop-hostname-len |
| F-2 | snoop_removeRelayAgentOptions: the walk trusts the length bytes and END up to the 1024-option limit, then memmove() over the rest | CWE-125, CWE-787 | REQ-OPT-1, REQ-AV-1 | options/remove_walk | a client message of type Offer with option 82 and no END: ASan stack-buffer-overflow READ in snoop_removeRelayAgentOptions at IP sizes 2000, 3990 and 4000; the plain build ends with SIGSEGV (139) at 3990 and 4000, survives 2000; size 4020 never reaches the handler (D-13); a small message passes clean | no report at any size; the client message is not walked as a reply | confirmed; fix aob/snoop-option-bounds |
| F-3 | snoop_packetHandler: the DHCP state is keyed on chaddr of client messages and server replies alike | CWE-290 | REQ-ST-1 | state/chaddr_spoof | two Discovers 3 s apart with the chaddr of an associated victim: event `02:00:00:bb:00:02_5` (the victim is disconnected); with a chaddr nobody associated: no event | no event for the victim; the self control raises its event on both builds | confirmed; fix aob/snoop-client-mac |
| F-4 (4a) | the option walk of a message without END runs into the bytes the previous packet left in the receive buffer | CWE-125, CWE-200 | REQ-OPT-2 | options/stale_walk | message B without END after a long message A: B is relayed with 511 bytes and carries option 224 (200 bytes) of A | B passes with 300 bytes and no byte of A | confirmed; fix aob/snoop-option-bounds |
| F-5 (4b) | fixed offsets 270 (option 53) and 56 (chaddr) read on packets of any length | CWE-125 | REQ-OPT-3 | options/short_packet | UDP packets with 0 and 10 bytes of payload pass as 309 bytes and one with 242 as 270: longer than sent, with bytes the client did not send | packets of 270 bytes or less pass unchanged | confirmed; fix aob/snoop-option-bounds |
| F-6 (4c) | a client state for every chaddr; no limit, no tie to the sender | CWE-770 | REQ-ST-2 | state/chaddr_flood | 2000 Discovers with random chaddr from one client: 2001 client states | 1 client state | confirmed; fix aob/snoop-client-mac. The resident set of the ASan builds grows from about 7.5 MiB to about 24.5 MiB on both builds, so the memory is not evidence of F-6 (allocator quarantine); the count of states is |
| 4d | positive controls | - | REQ-RLY-1, REQ-RLY-2, REQ-ST-4 | relay/exchange, state/chaddr_spoof self, state/lease_renew 172.20.20.20 | a whole Discover/Offer/Request/Ack: 82 added (circuit ID, remote ID = chaddr) and removed; a stalled exchange raises `<mac>_5` | same | passes on both builds |
| F-7 | snoop_addRelayAgentOptions reads the type at offset 270 only; with the client's option 82 first, the replace path never runs | CWE-20 | REQ-RLY-3 | relay/client_option82 | client 82 before 53, also behind two PAD options: the client's option 82 is relayed, no option 82 of the snooper (with PAD the handler does not even see the type: it reads byte 270); 82 after 53: replaced correctly | the client's option 82 is dropped wherever it is; the snooper's own is relayed | new; fix aob/snoop-client-option82 (24fad14) |
| F-8 | the IP total length of each changed packet is written without htons() unless `__686__` is defined | CWE-198 | REQ-RLY-4 | relay/ip_length | request of 337 bytes: tot_len 20737 (0x5101); reply of 272 bytes: tot_len 4097 (0x1001) | with `-D__686__` as in the repository's build (D-17): correct on both builds | not a bug of the published build; Q-1 |
| F-9 | the DHCP state ends only when the Ack's yiaddr is 172.20.20.20; otherwise the 3 s timer keeps running | CWE-697 | REQ-ST-3 | state/lease_renew | a whole exchange with yiaddr 10.20.20.20, then a renewal Request after 3.5 s: event `02:00:00:aa:00:01_5` (the client is disconnected); with 172.20.20.20: no event | same | new; depends on assumption A-1; no fix branch |
| F-10 | dhcp_snooper_init: `while (recv() >= 0)` then `exit(0)`; recv() fails with ENOBUFS when the queue socket overflows | CWE-755, CWE-400 | REQ-AV-2 | relay/burst | 1400-byte datagrams to port 67 for 3 s: user_dropped of queue 1 grows and the snooper ends with status 0 (the whole process); by hand, four senders of 50000 Discovers end it after about 170 packets on both builds | the snooper keeps running and relays the next Discover with its option 82 | new; fix aob/snoop-recv-enobufs (4741b0b) |

## Variant hunt

- The same trust in a length byte: `snoop_addRelayAgentOptions` walks the
  options of client messages to find 12 and 82 (covered by F-1, F-4 and
  F-7 tests); the removal walk (F-2).
- The same fixed offsets: option 53 at 270 and chaddr at 56 in the
  handler and in both functions (F-5, F-7).
- The same trust in chaddr: client list (`snoop_AddClientListEntry`,
  `snoop_RemoveClientListEntry`): open question Q-5.
