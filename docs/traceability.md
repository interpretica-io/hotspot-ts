# Traceability

## Requirement to tests

| Requirement | Tests |
|---|---|
| REQ-HOST-1 | host-baseline/accounts |
| REQ-HOST-2 | host-baseline/account_integrity |
| REQ-HOST-3 | host-baseline/fs_perm |
| REQ-HOST-4 | host-baseline/proc_owners |
| REQ-DEP-1 | deployment/install_manifest |
| REQ-DEP-2 | deployment/dut_up |
| REQ-RLY-1 | relay/exchange |
| REQ-RLY-2 | relay/exchange |
| REQ-RLY-3 | relay/client_option82 |
| REQ-RLY-4 | relay/ip_length |
| REQ-HN-1 | hostname/host_name |
| REQ-HN-2 | hostname/host_name len=63..255 |
| REQ-OPT-1 | options/remove_walk |
| REQ-OPT-2 | options/stale_walk |
| REQ-OPT-3 | options/short_packet |
| REQ-AV-1 | options/remove_walk (every iteration), deployment/dut_up |
| REQ-AV-2 | relay/burst |
| REQ-ST-1 | state/chaddr_spoof |
| REQ-ST-2 | state/chaddr_flood |
| REQ-ST-3 | state/lease_renew |
| REQ-ST-4 | state/chaddr_spoof chaddr=self, state/lease_renew (controls) |
| REQ-LOG-1 | excluded: the log file is not checked (D-10) |
| REQ-CFG-1 | excluded: sysevent is stubbed (D-10) |

## Test to requirements

| Test | Requirements | Findings |
|---|---|---|
| host-baseline/accounts | REQ-HOST-1 | - |
| host-baseline/account_integrity | REQ-HOST-2 | - |
| host-baseline/fs_perm | REQ-HOST-3 | - |
| host-baseline/proc_owners | REQ-HOST-4 | - |
| deployment/install_manifest | REQ-DEP-1 | - |
| deployment/dut_up | REQ-DEP-2, REQ-AV-1 | - |
| relay/exchange | REQ-RLY-1, REQ-RLY-2 | positive control of the relay |
| relay/client_option82 | REQ-RLY-3 | F-7 |
| relay/ip_length | REQ-RLY-4 | F-8 |
| relay/burst | REQ-AV-2 | F-10 |
| hostname/host_name | REQ-HN-1, REQ-HN-2 | F-1 |
| options/remove_walk | REQ-OPT-1, REQ-AV-1 | F-2 |
| options/stale_walk | REQ-OPT-2 | F-4 |
| options/short_packet | REQ-OPT-3 | F-5 |
| state/chaddr_spoof | REQ-ST-1, REQ-ST-4 | F-3 |
| state/chaddr_flood | REQ-ST-2 | F-6 |
| state/lease_renew | REQ-ST-3, REQ-ST-4 | F-9 |
