# Threat model

## Assets

| Asset | Why |
|---|---|
| A1 availability of the hotspot DHCP | every client of the public SSID needs it; a stuck snooper with a bound queue blocks it |
| A2 memory of CcspHotspot | root process: a write primitive on its stack is a step to code execution on the gateway |
| A3 integrity of option 82 | the operator accounts a client to a gateway and an SSID by it |
| A4 the association of other clients | the snooper can make OneWifi disconnect any client |
| A5 memory of the gateway | a list that one client can grow without bound |
| A6 data of other clients | hostnames and options of one client must not reach the server in another client's message |

## Entry points

| ID | Entry point | Who reaches it | Before authentication | Agent role |
|---|---|---|---|---|
| EP1 | DHCP client messages to port 67 through the queue | any client of the open SSID | yes, and before it has an address | ATT (client container) |
| EP2 | DHCP replies to port 68 through the queue | the server; also any client of the SSID (port 68 is in the rule, and the source is not checked) | yes | SRV (server container) |
| EP3 | rbus event RejectAssociatedClient | published by the snooper, consumed by OneWifi | local trust | IUT (subscriber, D-6) |
| EP4 | sysevent and syscfg | operator | local trust | not attacked (D-10) |

## Threats

| ID | EP | STRIDE | Asset | CWE | Rating | Tests |
|---|---|---|---|---|---|---|
| T-1 | EP1 | D, (E) | A2, A1 | CWE-193, CWE-787 | high: one byte written past a stack buffer by one Discover; longer names drop the payload (F-1) | hostname/host_name |
| T-2 | EP1 | D, (E) | A2, A1 | CWE-125, CWE-787 | high: a client message taken for a reply walks past the stack buffer and memmove() writes over the stack; the plain build crashes (F-2) | options/remove_walk |
| T-3 | EP1 | S | A4 | CWE-290 | high: a client makes OneWifi disconnect another client by writing its MAC into chaddr (F-3) | state/chaddr_spoof |
| T-4 | EP1 | I | A6 | CWE-125, CWE-200 | medium: the walk of a message without END takes the bytes of the message before it into the relayed request (F-4) | options/stale_walk |
| T-5 | EP1 | T | A3 | CWE-125 | medium: a short packet takes the type and chaddr of the packet before it and is relayed with bytes nobody sent (F-5) | options/short_packet |
| T-6 | EP1 | D | A5 | CWE-770 | medium: one client makes the snooper keep a state for every chaddr it invents (F-6) | state/chaddr_flood |
| T-7 | EP1 | S, T | A3 | CWE-20 | medium: a client's own option 82 placed before option 53 is relayed in place of the snooper's, and option 53 is lost (F-7) | relay/client_option82 |
| T-10 | EP1 | D | A1 | CWE-755 | high: a burst of datagrams from a client fills the queue socket, recv() fails with ENOBUFS and the snooper calls exit(), ending CcspHotspot (F-10) | relay/burst |
| T-8 | EP1, EP2 | D | A1 | CWE-198 | unknown impact: the IP total length of each changed packet is written in host byte order (F-8) | relay/ip_length |
| T-9 | EP1, EP2 | D | A4 | CWE-697 | medium: a client that got any address but 172.20.20.20 is disconnected at its next DHCP message 3 s or more after its Discover (F-9) | state/lease_renew |
| T-10 | EP2 | D, T | A1, A3 | CWE-20 | low: a client sends Offer/Ack to port 68 of another client | options/remove_walk sends the reply type to port 67; port 68 from a client is an idea (security-ideas.md) |

## Controls the product claims

The `forward_and_replace` relay mode is meant to replace a client's
option 82 (RFC 3046 2.1); it does so only when option 82 comes after
option 53 (F-7). `memcpy_s()` of safeclib is the bound on the hostname
copy; it accepts 64 bytes into a 64-byte buffer and the terminator lands
past it (F-1). The 1024-option limit of the removal loop ("busy loop"
fix) bounds the count, not the bytes (F-2). The 3-second timer is the
control against clients that never finish DHCP; it trusts chaddr (F-3).
