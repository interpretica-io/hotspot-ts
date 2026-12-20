# Security test ideas

| Idea | Source | Test or decision |
|---|---|---|
| Hostname of 0, 1, 63, 64, 65, 255 bytes | F-1, boundaries of host_str[64] | hostname/host_name |
| Client message with option 53 = Offer and option 82, long options without END, fragmented | F-2 | options/remove_walk |
| The same with an END inside the packet | F-2 | small iteration of options/remove_walk (END is missing, but the walk stops inside the stale bytes) |
| A message larger than the 4096-byte receive buffer | F-2, D-13 | options/remove_walk size 4020 |
| Two Discovers 3 s apart with the chaddr of another client | F-3 | state/chaddr_spoof victim |
| The same with an address nobody associated | F-3 | state/chaddr_spoof stranger |
| A message without END after a long one | F-4 | options/stale_walk |
| UDP packets of 28 to 300 bytes after a whole Discover | F-5 | options/short_packet |
| Discovers with thousands of invented chaddr values | F-6 | state/chaddr_flood |
| A client's own option 82 before and after option 53 | RFC 3046 2.1, found by the suite (F-7) | relay/client_option82 |
| A burst faster than the snooper: drops of the queue socket | found by the suite while chaddr_flood ran (F-10) | relay/burst |
| IP total length after the change, both directions | found while reading the handler (F-8) | relay/ip_length |
| A renewal after a whole exchange with and without the address 172.20.20.20 | found while reading the handler (F-9) | state/lease_renew |
| A client that sends Offer or Ack to port 68 of the gateway (spoofed server) | EP2 | rejected for now: in the lab the gateway is the receiver of port 68 too (D-1), so the test would show the same path as relay/exchange; needs the bridge topology (Q-2) |
| Option 52 (overload) that moves options into sname/file | RFC 2132 9.3 | rejected: the snooper does not read sname or file |
| A Release with a spoofed chaddr removes another client from the client list | snoop_RemoveClientListEntry(gRemote_id) | open: Q-5 |
| Max message size option (57) below 576 | the walk shrinks max_len | not written: no finding on the paths it changes; idea kept |
| Flood of messages to fill the queue while the snooper is slow | A1 | not written: the queue limit is the kernel's; Q-3 |
