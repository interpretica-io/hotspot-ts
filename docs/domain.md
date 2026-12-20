# Domain

## Product

rdkcentral/hotspot is the public Wi-Fi ("xfinitywifi") part of RDK-B
gateways (Apache-2.0). The process CcspHotspot runs the GRE tunnel
keep-alive (hotspotfd) and the DHCP snooper (`source/hotspotfd/
dhcpsnooper.c`). The snooper takes the DHCP packets of the hotspot
bridges from an NFQUEUE that `service_gre.sh` of utopia sets up:

    iptables -A FORWARD -o <hotspot bridge> -p udp --dport=67:68 \
        -j NFQUEUE --queue-bypass --queue-num N

For each client message it adds a Relay Agent Information option (82)
with the circuit ID of the SSID and the client MAC address as remote ID;
from each server reply it removes option 82. It keeps a client list
(hostname, address, status) for the data model, and a DHCP state per
client: a client whose DHCP does not finish within 3 s is reported to
OneWifi on rbus (`RejectAssociatedClient`), which disconnects it.

Code under test: develop 39c772c. Fixed build: develop with the local
branches aob/snoop-hostname-len (0bc4de2), aob/snoop-option-bounds
(4b50162) and aob/snoop-client-mac (501a524) merged
(`harness/make-src.sh`).

## Environment and impact

A cable gateway in a home whose owner shares a public SSID. The clients
of that SSID are strangers: they have no credentials and no address when
they send DHCP. CcspHotspot runs as root. When the snooper fails, the
`--queue-bypass` of the rule lets DHCP through without option 82 while
the queue has no listener, so the hotspot service loses its client
accounting; a snooper that hangs with the queue bound blocks DHCP of
every hotspot client.

## Actors

| Actor | Trust | Reach |
|---|---|---|
| Client of the hotspot SSID | none: open SSID, no address yet | DHCP messages to the bridge, any content, any chaddr, IP fragments |
| DHCP server behind the GRE tunnel | trusted operator | Offer, Ack with option 82 |
| OneWifi | trusted, same host | subscribes to RejectAssociatedClient; sends the association list |
| Operator | trusted | syscfg, sysevent, TR-181 |

## Interfaces

| Interface | Spec | In scope |
|---|---|---|
| DHCP client messages through NFQUEUE | RFC 2131, RFC 2132, RFC 3046 | yes: relay, hostname, options, state groups |
| DHCP server replies through NFQUEUE | RFC 2131, RFC 3046 | yes: relay group, options/remove_walk |
| IPv4 header of the packets it changes | RFC 791 | yes: relay/ip_length |
| rbus event RejectAssociatedClient | no public spec (OneWifi subscribes) | yes: state group, through a subscriber of the suite (D-6) |
| Association list from OneWifi (RSSI) | none | given by the lab driver (D-10) |
| syscfg, sysevent, PSM, telemetry | RDK-B | stubbed (D-10), not attacked |
| `/var/tmp/dhcp_snooperd.log` | none | not checked |

## Data

Client MAC addresses and hostnames are personal data. The circuit ID
names the gateway and the SSID. Option 82 is how the operator's server
accounts the client to the gateway: it is integrity-critical.

## Lifecycle

Install (part of the CcspHotspot image), start (when the hotspot is
enabled), operation (clients come and go), stop. The suite covers start
and operation. Configuration changes through sysevent are out of scope
(D-10).

## Standards

RFC 2131 and RFC 2132 (DHCP and its options), RFC 3046 (Relay Agent
Information: a relay must not forward option 82 it got from a client
it does not trust, 2.1, and removes it from replies, 2.2), RFC 791 (IPv4
total length). ETSI EN 303 645 provision 5.6 (attack surface) and 5.9
(resilience) give the availability requirements. No certification
target (D-15).

## Domain pitfalls

DHCP option walks that trust the length byte and the END option. Fixed
offsets into a packet of any length. State keyed on a field the sender
writes (chaddr). Packets that the kernel reassembles from fragments,
larger than any DHCP message the code expects.
