# Topology

| Role | Agent | Placement | Privilege | Used by | Why separate |
|---|---|---|---|---|---|
| IUT | Agt_A | local (lab host) | root: Docker, namespaces of the gateway | every lab test: container `hotspot-ts-gw` (172.18.67.2) with the NFQUEUE rule, rtrouted and the snooper; RPC server `pco_gw` in its network namespace (receivers on ports 67, 68, 1067 and a raw socket); `pco_bus`, the rbus subscriber in its namespaces; `pco_iut` on the host (/proc, the control FIFO, Docker) | the machine under test |
| ATT | Agt_X | local (lab host) | root: Docker, namespaces of the client | relay, hostname, options, state: container `hotspot-ts-cl` (172.18.67.10, MAC 02:00:00:aa:00:01); RPC server `pco_cl` in its network namespace sends from port 68 | the client of the SSID of the threat model: its packets cross a link, are fragmented by its own kernel and reassembled by the gateway's, and carry its own MAC address, which the fix of F-3 compares with chaddr |
| SRV | Agt_S | local (lab host) | root: Docker, namespaces of the server | relay/exchange, relay/ip_length, state/lease_renew, options/remove_walk (control): container `hotspot-ts-srv` (172.18.67.3); RPC server `pco_srvnet` sends from port 67 | the DHCP server side: its replies come from another address and stack, as from behind the tunnel |

All three containers sit on the internal Docker network `hslab`
(172.18.0.0/16, no route out; `harness/build-lab.sh` creates it). The
agents run on one host; the roles are separated by network namespaces,
not by machines (D-3). `conf/rcf.conf` takes `TE_IUT`, `TE_ATT` and
`TE_SRV` hosts for a lab with three hosts, not used here. Tests take
agents by role (`TE_HOTSPOT_TA_IUT`, `TE_HOTSPOT_TA_ATT`,
`TE_HOTSPOT_TA_SRV`, set in `conf/env.localhost`).
