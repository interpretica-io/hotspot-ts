# hotspot-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
suite for the DHCP snooper of the RDK-B public Wi-Fi component,
[rdkcentral/hotspot](https://github.com/rdkcentral/hotspot)
(`source/hotspotfd/dhcpsnooper.c`).

The snooper runs unchanged, with a small lab driver in place of
CcspHotspot's `main()`, in a gateway container behind the NFQUEUE rule
of utopia's `service_gre.sh`, next to rtrouted. A client of the hotspot
SSID runs in a second container and the DHCP server side in a third, all
on an internal Docker network. A subscriber on rbus takes the place of
OneWifi. The client sends what any client of an open SSID can send
before it has an address; the upstream builds are the known-bad control
and the fixed builds run next to them.

| Group | What it checks |
|---|---|
| host-baseline | accounts, file permissions and process owners of the IUT host (tsf-fs) |
| deployment | the build set; the snooper with its queue bound, the event on rbus and a subscriber |
| relay | a whole Discover/Offer/Request/Ack exchange: option 82 added and removed (positive control); F-7: a client's own option 82; F-8: the IP total length of a changed packet |
| hostname | F-1: Host Name options of 0 to 255 bytes against the 64-byte buffer |
| options | F-2: a client message taken for a reply with option 82, up to 4020 bytes in fragments, sent up to 5 times; F-4: a message without END after a long one; F-5: UDP packets too short for the fixed offsets |
| state | F-3: Discovers with the chaddr of another client; F-6: thousands of invented chaddr values; F-9: a client that renews its lease |

Every lab test runs for `build` in `vuln` (develop 39c772c) and `fixed`
(develop with the five fix branches below merged), with ASan; the tests
where a crash is the point (options/remove_walk, deployment/dut_up) also
run the plain builds. A test reads the snooper's own debug lines, fails
with `trace.target-not-reached` when the message did not reach the code
under test, and reports a sanitizer error by kind, access and function.
Expected results are in `conf/trc.xml`.

## Fix branches

Branches of [interpretica-io/hotspot](https://github.com/interpretica-io/hotspot), based on develop 39c772c:

| Branch | Findings | Tests |
|---|---|---|
| aob/snoop-hostname-len (0bc4de2) | F-1 | [hostname](hotspot-ts/hostname) |
| aob/snoop-option-bounds (5285e35) | F-2, F-4, F-5 | [options](hotspot-ts/options) |
| aob/snoop-client-mac (b4b4887) | F-3, F-6 | [state](hotspot-ts/state) |
| aob/snoop-client-option82 (24fad14, on top of aob/snoop-option-bounds and aob/snoop-client-mac) | F-7 | [relay/client_option82](hotspot-ts/relay) |
| aob/snoop-recv-enobufs (4741b0b) | F-10 | [relay/burst](hotspot-ts/relay) |

F-8 does not fail with `-D__686__`, which the repository's own build
options pass (D-17). F-9 has no fix branch and is expected to fail on
both builds (D-16). The findings, with what each test observed, are in
[docs/findings-intake.md](docs/findings-intake.md).

## How it works

Tests use TE and tsf APIs: `tapi_container` for the three containers and
the programs in the gateway, `tapi_job` filters for the output of the
snooper, TE socket RPCs for every packet, `tapi_fs` for the build set
and the host baseline. The agent library `agent/rpcs_hotspot` adds
native RPCs:

- `hotspot_netns_enter`: move a fresh RPC server into the network
  namespace of a container, so that the socket RPCs act there (D-3);
- `hotspot_bus_sub_start`, `_read`, `_stop`: subscribe to the event of
  the snooper with the rbus library of the gateway container and return
  each event typed (D-6);
- `hotspot_proc_owners`: the UIDs of every process, for the host
  baseline;
- `hotspot_proc_mem`: the resident set of the snooper (D-12).

DHCP messages are built and parsed on the engine
(`hotspot-ts/lib/hotspot_ts_dhcp.c`, D-7). The programs that run are the
deployment's own (`iptables`, `rtrouted`, the snooper) and `docker rm -f`
for a container a killed run left (D-5, D-14).

## Lab and build set

`harness/lab/` holds the lab image (`Dockerfile`: Ubuntu 24.04,
libnetfilter-queue, safeclib, rbus 2.7.0), the driver
`snooper_main.c`, the stubs of the RDK-B headers the snooper includes
(D-10) and `build.sh`. Then:

    harness/make-src.sh ~/src/advent_of_bugs/hotspot ~/aob/hotspot-ts-src
    harness/build-lab.sh ~/aob/hotspot-ts-src ~/aob/hotspot-ts-build

`make-src.sh` writes `up` (develop 39c772c) and `fixed` (a temporary
clone with the three branches merged) and does not touch the clone's
checkout. `build-lab.sh` builds the image if it is missing, creates the
network if it is missing and builds the four snoopers in a container.

`<out>` is `HOTSPOT_TS_BUILD` of the run (default
`$HOME/aob/hotspot-ts-build`); the image is `HOTSPOT_TS_IMAGE` (default
`aob-hotspot:24.04`), the network `HOTSPOT_TS_NET` (default `hslab`).

## Run

TE next to the suite (`../test-environment`), three local root agents:

    ./scripts/run.sh guess --cfg=localhost

One group: add `--tester-run=hotspot-ts/<group>`. Do not run it while
Docker builds run on the same host: the timing of the 3-second DHCP
timer of the state group depends on it.
`harness/gen-trc.py` writes `conf/trc.xml` from the package files and the
expected results; `scripts/check-ts-xml.py .` must print OK.

## Documents

`docs/` holds the domain, the requirements, the threat model, the
findings, the decisions, the open questions and the topology the suite
is built from.

## License

Apache-2.0 (LICENSE). The snooper under test is Apache-2.0 code of
rdkcentral/hotspot; the suite holds none of it.
