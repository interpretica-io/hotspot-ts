# Decisions

## D-1 The hook is in the INPUT chain of the gateway, not FORWARD on a bridge
Context: production queues the DHCP packets that a hotspot bridge
forwards (`-A FORWARD -o <bridge>`, service_gre.sh). iptables sees
bridged frames only with br_netfilter loaded.
Options: (a) a bridge in the gateway container and FORWARD, which needs
br_netfilter in the kernel of the lab host; (b) INPUT of the gateway,
the client and the server sending to the gateway's own address.
Choice: (b): `iptables -A INPUT -p udp --dport 67:68 -j NFQUEUE
--queue-bypass --queue-num 1`, run in the gateway container with
`tapi_container_exec()` (the deployment's own command; only its exit
status is used).
Why: br_netfilter is a host-wide module; loading it changes the
filtering of every bridge of the shared lab host (Docker networks of
other users included), which the lab rules forbid. The snooper sees the
same thing in both cases: an IPv4 packet with UDP to port 67 or 68, the
source MAC address of the frame (`nfq_get_packet_hw()`, which the fix of
F-3 uses), and a reassembled packet when the client sent fragments (the
gateway's local delivery reassembles before INPUT, as conntrack does
before FORWARD in production).
Consequences: the packets the snooper changed are delivered to the
gateway, not sent on a wire. A receiver on the wire would drop a packet
with a wrong IP total length (F-8); the local stack does not check it
again, so relay/ip_length reads the header with a raw socket of the
gateway instead. Broadcast Discovers become unicast to the gateway. The
remote ID and the event key are the same.
Verified by: deployment/dut_up (queue bound), relay/exchange (both
directions), state/chaddr_spoof self (hardware address present).

## D-2 Three containers on an internal Docker network with fixed addresses
Context: the roles need their own network stacks (D-3) and addresses
the tests know.
Choice: `tapi_container_run()` of the lab image three times on network
`hslab` (internal, 172.18.0.0/16): gateway 172.18.67.2 (NET_ADMIN for
the iptables rule, the build set mounted read-only at `/hsts-bin`),
server 172.18.67.3, client 172.18.67.10 with MAC 02:00:00:aa:00:01
(`--ip`, `--mac-address` as extra arguments of tsf-container). A fresh
set per test; `tapi_container_remove()` in the cleanup.
Why: the snooper keeps state per client and a client list; a fresh
gateway per test resets it. An internal network has no route off the
host. tsf-container has no network API, so `harness/build-lab.sh`
creates `hslab` once.
Verified by: deployment/dut_up checks the address of each container.

## D-3 Each role's sockets come from an RPC server in its container's network namespace
Context: the tests send and receive with TE socket RPCs (`rpc_socket`,
`rpc_bind`, `rpc_sendto`, `rpc_poll`, `rpc_recv`); the agents run on the
host.
Options: an agent inside each container (needs the TE agent in the image
and a way in for RCF), the native RPC `hotspot_netns_enter` that moves a
fresh RPC server into the network namespace of the container's first
process (`setns(CLONE_NEWNET)`), or a program in the container.
Choice: the native RPC. Each test creates `pco_gw`, `pco_cl` and
`pco_srvnet` anew (`rcf_rpc_server_get()` without REUSE) and destroys
them in the cleanup; a server that entered a namespace is not used
again. The RPC transport of TE is a Unix socket bound by path in the
host's mount namespace, which a change of network namespace does not
touch.
Why: no scripts, and the client's kernel fragments what does not fit
its MTU, as a real client's would (options/remove_walk).
Verified by: every lab test; deployment/dut_up.

## D-4 Agents and roles
Three local root agents: IUT (Agt_A), ATT (Agt_X), SRV (Agt_S), one per
role of the threat model (docs/topology.md). Roles are taken from
`TE_HOTSPOT_TA_*`; the prologue checks that each is running as root and
that Docker answers on each.

## D-5 Leftover containers are removed with the docker CLI
`tapi_container_remove()` needs the handle of a container this test
made. A container left by a killed test is removed by name with `docker
rm -f <name>` through `tapi_job_simple_create()` with an argv array. Only
the exit status is used; the output is logged, never parsed. This is the
one program outside the deployment's own commands the suite runs, in
one function (`remove_stale()` in lib/hotspot_ts.c).

## D-6 A native RPC subscribes to the rbus event in the place of OneWifi
Context: the snooper publishes `Device.X_COMCAST-COM_GRE.Hotspot.
RejectAssociatedClient` on rbus with the value "<mac>_<vap index>";
OneWifi subscribes. F-3, F-9 and the controls of the state group read
that event. No TE TAPI or tsf module speaks rbus.
Options: a sanity program in the gateway whose output is parsed (the
exploration did that; rejected: a script with a parser); linking rbus
into the agent (the host has no rbus, and the lab's rbus lives in the
image); a native RPC that forks a child, enters the network and mount
namespaces of the gateway, `dlopen()`s the image's `librbus.so.0`,
subscribes with `rbusEvent_Subscribe()` and passes each event to the
RPC server through a pipe.
Choice: the native RPC (`hotspot_bus_sub_start`, `_read`, `_stop`,
agent/rpcs_hotspot). The rbus API it uses is the public one of rbus
v2.7.0, declared in the RPC file. The result is typed: the return code
of the subscription, and each event's name and value.
Why: the subscriber is a real rbus client of the broker in the gateway,
as OneWifi is; the test sees what OneWifi would see.
Verified by: deployment/dut_up (the provider logs the subscription; a
subscription to an event nobody provides must fail, the known-bad
control), and the self control of state/chaddr_spoof.

## D-7 DHCP messages are built and parsed on the engine
One builder and one parser (lib/hotspot_ts_dhcp.c), pure logic. The
parser never reads past the bytes it got; an option that would run past
them marks the message malformed, which is a finding, never an empty
result. Every test logs the parsed message as an artifact.

## D-8 What the tests read from the snooper: its own lines and ASan
The snooper prints debug lines at its default log level 3 (noise):
`queue_id`, `host_str`, `DHCP Discover`, the line before option 82
removal; the lab driver prints its own (`snooper-lab: rbus up`,
`assoc`, `states`, `subscribe`). They reach the test through job filters
of `tapi_container_job_exec()`. ASan reports are parsed in one function
(`san_parse_line()`): kind, access, first frame outside libc and the
runtime. A test whose target line is missing and that saw no report ends
with `trace.target-not-reached`, never passes. Coverage of the flagged
lines and an strace layer are not recorded: `trace.not-assessed`
(open question Q-4).

## D-9 The message type is read where the snooper reads it
The snooper takes the message type from offset 270 of the packet, which
is option 53 only when it is the first option. Every message of the
suite puts option 53 first, except where the place of the option is the
point of the test (relay/client_option82 before).

## D-10 The lab driver and the stubs: what is real and what is not
Real, unchanged: `source/hotspotfd/dhcpsnooper.c` of the tree under test,
its headers, libnetfilter_queue, safeclib (rurban), rbus v2.7.0 and
rtrouted. Lab: `harness/lab/snooper_main.c` replaces CcspHotspot's
`main()` and hotspotfd: it sets the globals hotspotfd sets from syscfg
(snooper on, circuit and remote ID on, one queue), the circuit ID from
`SNOOP_CIRCUIT`, the table of the XB8 VAPs (HotspotLib.c), registers the
event on rbus as hotspotfd does, and starts `dhcp_snooper_init()`. A
FIFO stands in for OneWifi's association list (`assoc`) and gives the
count of client states (`states`, D-12). Stubs (`harness/lab/stubs`):
CCSP trace macros to stderr, `vlanSyncData_s` field for field, the
safec error macro, telemetry, syscfg and sysevent, none of which the
code paths under test read.
Why: CcspHotspot needs the CCSP message bus, PSM, syscfg and the GRE
interfaces; none of them are in the paths under test, and none are
available outside an RDK-B image.
Consequence: the sysevent-driven reconfiguration of the snooper and the
data model are not tested.

## D-11 Build set
`harness/make-src.sh` makes two trees from the hotspot clone: `up`
(git archive of develop 39c772c) and `fixed` (a temporary clone with the
five fix branches merged; a conflict stops it). `harness/build-lab.sh`
builds each in the lab image, plain and with ASan (`-g -O1
-fno-omit-frame-pointer`, `-D_XB8_PRODUCT_REQ_ -DRDK_ONEWIFI -D__686__`), into
`$HOTSPOT_TS_BUILD/bin/snooper.{vuln,fixed}{,.asan}` with the list of
commits in `bin/SOURCES`. deployment/install_manifest checks the set.

## D-12 The count of client states comes from the lab driver
F-6 is about the per-chaddr states of `client_list`. The list is a
global of dhcpsnooper.c with no accessor. The lab driver walks it when
the test writes `states` to its FIFO and prints the count; the test
sends that only when no packet is in flight. The memory of the snooper
comes from /proc of the IUT host through the native RPC
`hotspot_proc_mem` (VmRSS, VmHWM of the process of that name in the PID
namespace of the gateway).

## D-13 A message larger than the receive buffer is a limit, not a pass
`dhcp_snooper_init()` reads the queue into a 4096-byte buffer. A packet
of 4020 bytes no longer fits with its netlink headers, the read is cut
and the handler never runs. options/remove_walk keeps size 4020 and
expects `trace.target-not-reached` on both builds: it shows where the
walk of F-2 can no longer be reached, and fails if that ever changes.

## D-14 Raw programs the suite runs
Only the deployment's own commands: `iptables` (the hook, D-1),
`rtrouted -f` and the snooper itself, each with an argv array in the
gateway container; and `docker rm -f` of D-5. Nothing they print is
parsed except the lines of the snooper (D-8).

## D-15 Standards
RFC 2131/2132 (DHCP), RFC 3046 (option 82), RFC 791 (IPv4) give the
functional requirements; ETSI EN 303 645 5.6 and 5.9 the availability
ones. No certification target.

## D-16 Findings without a fix branch are expected FAILED on both builds
F-7, F-8 and F-9 were found while the suite was written. F-7 now has a fix
branch (aob/snoop-client-option82) and F-8 does not fail with `__686__`
(D-17); F-9 keeps no fix branch
exists for them. Their iterations are expected FAILED for the fixed
build too, so that a later fix shows as an unexpected pass, not as
nothing.

## D-17 The lab defines `__686__` as the build of the repository does
Context: the snooper writes the IP and UDP lengths of a changed packet
through `bswap_16()` only when `__686__` is defined; otherwise it writes
the IP total length in host byte order (F-8). The first lab build left
the macro out, and relay/ip_length failed on both builds.
Options: keep the lab without the macro and report F-8 as a bug, or
build as the repository does. `cov_docker_script/configure_options.conf`
of rdkcentral/hotspot passes `-D__686__` with the other product defines.
Choice: harness/lab/build.sh passes `-D__686__`. relay/ip_length stays
as a regression guard and is expected to pass on both builds.
Consequence: F-8 is not reported as a bug of the published build. A
build without the macro on a little-endian target would still write
the wrong length; Q-1 keeps that question.

## D-18 Drops of the queue come from /proc through file RPCs
Context: relay/burst must show that the burst filled the socket of the
snooper, or a surviving snooper proves nothing. The kernel counts the
packets it could not hand to the socket in the user_dropped column of
/proc/net/netfilter/nfnetlink_queue of the network namespace.
Options: a tsf module (none covers nfnetlink_queue), libnetfilter_queue
over a native RPC (it reads no counters), or the /proc file.
Choice: `hotspot_ts_queue_drops()` in lib/hotspot_ts_io.c reads the file
with rpc_open()/rpc_read() on the RPC server in the gateway namespace
(D-3) and parses it in one place; a line with other than nine numbers is
TE_EPROTO, never zero drops. The burst itself is rpc_simple_sender() of
TE on a connected UDP socket of the client.
Consequence: the control of relay/burst is the growth of user_dropped.
