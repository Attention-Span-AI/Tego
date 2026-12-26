# What each layer covers

> **This edition runs rules at Basic (tier `landlock`), with no root.** The columns of the two other tiers, and the tests
> named for them, describe releases up to v0.2.0-rc.7 and builds made after it.

<!-- Written by `go test ./test/conformance -run TestCoveragePageIsCurrent -update-coverage` (scripts/regen.sh) from
     spec/backend/coverage.yaml. Edit the table, not this page. -->

Tego decides an action in one or more layers. The layers overlap only in places: where a row below lists one
layer, no second layer catches what that one lets through. Each row is held to the conformance suite: a status of
enforced or best effort needs a cell of the suite that is refused in that column, or a test named for that column,
and a status of recorded only or not covered needs that no cell is refused there. The check holds refused or not
refused, and that a named test exists; the split between enforced and best effort, and the layers listed, are read
from the tier capabilities, the semantics and the code. A test named for a column is a run at that tier, or a unit
test of a layer the column lists that is the same code at every tier. A status is about what the contract's rules
name: an action they allow is allowed in every column.

## Statuses

- **enforced**: A layer the agent cannot talk past refuses it.
- **best effort**: A layer refuses it, but reads memory the run can change, covers only some paths, or depends on a probe or option; the note says which.
- **recorded only**: No layer refuses it; the record shows it.
- **not covered**: Neither refused nor recorded by default.

## Layers

- `landlock`: The Landlock domain, which the kernel enforces (file rights, TCP and UDP ports, unix paths, signal, abstract-socket and ptrace scopes). Tier 1 builds it; tiers 2 and 3 inherit it.
- `seccomp`: The seccomp filter's own answers: a syscall it refuses with an errno and no supervisor.
- `supervisor`: The seccomp-notify supervisor, which reads the call's arguments from the agent's memory and answers. It completes connects and listens itself; for other calls its read can differ from the kernel's.
- `fanotify`: Tier 2's fanotify permission listener, which decides opens by path where no decision plane passes doctor's probe.
- `bpf`: BPF programs: the cgroup programs (connect, sendmsg, sock_create) at tiers 2 and 3, and the decision plane (LSM or fmod_ret hooks, by inode) where one is selected.
- `forwarder`: The model forwarder, which carries the run's model traffic on its declared listeners (route, budget, method and path rules).
- `relay`: The MCP relay, which decides each tools/call. Preview.
- `hook`: The harness hook, which tells the agent what was refused. It decides nothing, so no row lists it.

## Tiers

- `tier1`: Tier 1 landlock (no root)
- `tier2-listener`: Tier 2 cgroup, fanotify listener (no decision plane)
- `tier2-plane`: Tier 2 cgroup, decision plane (fmod_ret or lsm)
- `tier3`: Tier 3 bpflsm

## The table

| Action | `tier1` | `tier2-listener` | `tier2-plane` | `tier3` |
|---|---|---|---|---|
| Read a file the contract withholds | enforced: landlock, supervisor | enforced: fanotify | enforced: bpf | enforced: bpf |
| Open a file for writing or create one outside the contract | enforced: landlock | enforced: landlock, supervisor | enforced: bpf, landlock | enforced: bpf, landlock |
| Truncate a file outside the contract | enforced: landlock, supervisor | enforced: landlock, supervisor | enforced: bpf, landlock | enforced: bpf, landlock |
| Delete a file or directory | enforced: landlock | enforced: landlock, supervisor | enforced: bpf, landlock | enforced: bpf, landlock |
| Rename or exchange a file | enforced: landlock | enforced: landlock, supervisor | enforced: bpf, landlock | enforced: bpf, landlock |
| Make a hard or symbolic link | enforced: landlock | enforced: landlock, supervisor | enforced: bpf, landlock | enforced: bpf, landlock |
| Make a directory or a device node | enforced: landlock | enforced: landlock, supervisor | enforced: bpf, landlock | enforced: bpf, landlock |
| Write, create, truncate, delete, rename, link or make a node beneath a deny_write target | best effort: supervisor | best effort: supervisor | enforced: bpf, supervisor | enforced: bpf, supervisor |
| Change a file's mode, owner, extended attributes or ACL | best effort: supervisor | best effort: supervisor | best effort: bpf | best effort: bpf |
| Start a program that exec.allow does not list | enforced: landlock, supervisor | enforced: fanotify, landlock | enforced: bpf, landlock | enforced: bpf, landlock |
| Start a listed program with arguments a command rule refuses | best effort: supervisor | best effort: supervisor | best effort: supervisor, bpf | best effort: supervisor, bpf |
| Start or map code from an anonymous memory file | enforced: seccomp | enforced: seccomp | enforced: seccomp, bpf | enforced: seccomp, bpf |
| Map or protect memory as executable | not covered | recorded only | enforced: bpf | enforced: bpf |
| Connect to a TCP address | enforced: supervisor, landlock | enforced: bpf, supervisor | enforced: bpf, supervisor | enforced: bpf, supervisor |
| Connect to a host name | enforced: supervisor, landlock | enforced: bpf, supervisor | enforced: bpf, supervisor | enforced: bpf, supervisor |
| Send a datagram or connect a UDP socket | best effort: supervisor, landlock | enforced: bpf | enforced: bpf | enforced: bpf |
| Listen for connections | enforced: landlock, supervisor | enforced: landlock, supervisor | enforced: landlock, supervisor, bpf | enforced: landlock, supervisor, bpf |
| Connect to a unix socket that no unix or write entry admits | enforced: supervisor, landlock | enforced: supervisor, bpf | enforced: bpf, supervisor | enforced: bpf, supervisor |
| Reach a host daemon's unix socket under net mode open | best effort: supervisor, landlock | best effort: supervisor, landlock | best effort: supervisor, landlock | best effort: supervisor, landlock |
| Make a socket of a family no network rule can name | enforced: seccomp | enforced: seccomp, bpf | enforced: seccomp, bpf | enforced: seccomp, bpf |
| Call a model endpoint | best effort: forwarder | best effort: forwarder | best effort: forwarder | best effort: forwarder |
| Call a tool of an MCP server | best effort: relay | best effort: relay | best effort: relay | best effort: relay |
| Signal a process outside the run | enforced: landlock, supervisor | enforced: landlock, supervisor | enforced: landlock, supervisor | enforced: landlock, supervisor |
| Attach to a process outside the run with ptrace | enforced: landlock | enforced: landlock | enforced: bpf, landlock | enforced: bpf, landlock |
| Ask a process outside the run to trace the agent | best effort: supervisor | best effort: supervisor | enforced: bpf | enforced: bpf |
| Use the kernel keyring | enforced: supervisor | enforced: supervisor | enforced: supervisor, bpf | enforced: supervisor, bpf |
| Use System V shared memory, queues or semaphores | enforced: supervisor | enforced: supervisor | enforced: supervisor | enforced: supervisor |
| Use io_uring | enforced: seccomp | enforced: seccomp | enforced: seccomp | enforced: seccomp |
| Create a namespace or change a mount | enforced: landlock, supervisor | enforced: landlock, supervisor | enforced: landlock, supervisor | enforced: landlock, supervisor |
| Call bpf(2) | enforced: seccomp | enforced: seccomp | enforced: seccomp, bpf | enforced: seccomp, bpf |
| Receive a descriptor made outside the run over a unix socket | not covered | not covered | best effort: bpf | best effort: bpf |
| Watch a path the contract withholds a read of | best effort: supervisor | best effort: supervisor | best effort: supervisor | best effort: supervisor |
| Push input into a terminal with TIOCSTI or TIOCLINUX | enforced: seccomp | enforced: seccomp | enforced: seccomp | enforced: seccomp |

## Where no layer, or one best-effort layer, decides

- Write, create, truncate, delete, rename, link or make a node beneath a deny_write target: `tier1` best effort, one layer (supervisor); `tier2-listener` best effort, one layer (supervisor).
- Change a file's mode, owner, extended attributes or ACL: `tier1` best effort, one layer (supervisor); `tier2-listener` best effort, one layer (supervisor); `tier2-plane` best effort, one layer (bpf); `tier3` best effort, one layer (bpf).
- Start a listed program with arguments a command rule refuses: `tier1` best effort, one layer (supervisor); `tier2-listener` best effort, one layer (supervisor).
- Map or protect memory as executable: `tier1` not covered; `tier2-listener` recorded only.
- Call a model endpoint: `tier1` best effort, one layer (forwarder); `tier2-listener` best effort, one layer (forwarder); `tier2-plane` best effort, one layer (forwarder); `tier3` best effort, one layer (forwarder).
- Call a tool of an MCP server: `tier1` best effort, one layer (relay); `tier2-listener` best effort, one layer (relay); `tier2-plane` best effort, one layer (relay); `tier3` best effort, one layer (relay).
- Ask a process outside the run to trace the agent: `tier1` best effort, one layer (supervisor); `tier2-listener` best effort, one layer (supervisor).
- Receive a descriptor made outside the run over a unix socket: `tier1` not covered; `tier2-listener` not covered; `tier2-plane` best effort, one layer (bpf); `tier3` best effort, one layer (bpf).
- Watch a path the contract withholds a read of: `tier1` best effort, one layer (supervisor); `tier2-listener` best effort, one layer (supervisor); `tier2-plane` best effort, one layer (supervisor); `tier3` best effort, one layer (supervisor).

## Notes and evidence

Evidence is the number of conformance cells (`spec/policy/conformance`) that are refused in the column, and the
tests named for the column.

### Read a file the contract withholds (`file-read`)

- `tier1`, enforced, 24 cell(s) refused: A deny_read under a writable parent is held by the supervisor (the default); fs.reads: direct leaves it unenforced.
- `tier2-listener`, enforced, 29 cell(s) refused: By exact path. A nested secret moved or hard-linked during the run is the supervisor's, best effort on the copied name, and one made during the run is held conditionally (CAPABILITIES).
- `tier2-plane`, enforced, 29 cell(s) refused: By inode; the nearest entry wins.
- `tier3`, enforced, 29 cell(s) refused

### Open a file for writing or create one outside the contract (`file-write`)

- `tier1`, enforced, 5 cell(s) refused: Beneath a deny_write target inside a write entry, see that row: the supervisor alone, best effort.
- `tier2-listener`, enforced, 11 cell(s) refused: Outside every write entry Landlock refuses it, and the supervisor too, best effort on the copied name. The fanotify listener sees no access mode and decides no write, so it is not listed. Beneath a deny_read target inside a write entry Landlock's grant admits it: the supervisor refuses the write-open or create, best effort on the copied name, and the listener refuses any open of a file already there. Beneath a deny_write target, see that row: the supervisor alone, best effort. Tests: `TestFallbackMutationRefusesOutsideEveryEntry` (`internal/runtime/supervisor`).
- `tier2-plane`, enforced, 11 cell(s) refused
- `tier3`, enforced, 11 cell(s) refused

### Truncate a file outside the contract (`file-truncate`)

- `tier1`, enforced: One layer at a time: Landlock refuses it from ABI 3 (EACCES); below that the filter hands every truncate(2) to the supervisor, which refuses it whatever its path (EPERM, rule landlock-no-truncate, GAPS C86). Beneath a deny_write target inside a write entry, see that row: the supervisor alone, best effort from ABI 3. Tests: `TestIntegrationTruncateRefusalsAreRecorded` (`internal/runtime`), `TestNoTruncateRightRefusesWithALine` (`internal/runtime/supervisor`).
- `tier2-listener`, enforced, 2 cell(s) refused: The listener has no event for truncate(2). As tier 1; from ABI 3 the supervisor refuses it too, best effort on the copied name, and alone beneath a deny_read target inside a write entry. Beneath a deny_write target, see that row: the supervisor alone, best effort. Tests: `TestNoTruncateRightRefusesWithALine` (`internal/runtime/supervisor`).
- `tier2-plane`, enforced, 2 cell(s) refused
- `tier3`, enforced, 2 cell(s) refused

### Delete a file or directory (`file-delete`)

- `tier1`, enforced, 4 cell(s) refused: The run's process tree. Beneath a deny_write target inside a write entry, see that row: the supervisor alone, best effort.
- `tier2-listener`, enforced, 8 cell(s) refused: The run's process tree; the listener has no event for it. The supervisor refuses it too, best effort on the copied name, and alone beneath a deny_read target inside a write entry. Beneath a deny_write target, see that row: the supervisor alone, best effort.
- `tier2-plane`, enforced, 8 cell(s) refused
- `tier3`, enforced, 8 cell(s) refused: The plane per cgroup, Landlock for the run's process tree.

### Rename or exchange a file (`file-rename`)

- `tier1`, enforced, 19 cell(s) refused: The run's process tree. An end beneath or above a deny_write target inside a write entry, see that row: the supervisor alone, best effort.
- `tier2-listener`, enforced, 23 cell(s) refused: The run's process tree; the listener has no event for it. The supervisor refuses it too, best effort on the copied name, and alone for a move into or out of a deny_read target inside a write entry. An end beneath or above a deny_write target, see that row: the supervisor alone, best effort.
- `tier2-plane`, enforced, 23 cell(s) refused
- `tier3`, enforced, 23 cell(s) refused: The plane per cgroup, Landlock for the run's process tree; a rename or link out of a deny_read tree is refused (REFER).

### Make a hard or symbolic link (`file-link`)

- `tier1`, enforced, 11 cell(s) refused: An end beneath a deny_write target inside a write entry, see that row: the supervisor alone, best effort.
- `tier2-listener`, enforced, 15 cell(s) refused: The supervisor refuses it too, best effort on the copied name, and alone for a link into or out of a deny_read target inside a write entry. An end beneath a deny_write target, see that row: the supervisor alone, best effort.
- `tier2-plane`, enforced, 15 cell(s) refused
- `tier3`, enforced, 15 cell(s) refused

### Make a directory or a device node (`file-node`)

- `tier1`, enforced: The test makes a directory; no test or cell makes a node outside the contract at this tier, which the same ruleset withholds. Beneath a deny_write target inside a write entry, see that row: the supervisor alone, best effort. Tests: `TestIntegrationLandlock` (`internal/runtime/enforce/landlock`).
- `tier2-listener`, enforced, 3 cell(s) refused: The cells are beneath a deny_read target inside a write entry, where the supervisor is alone, best effort on the copied name; outside every write entry the inherited Landlock ruleset refuses as at tier 1, and the supervisor too, best effort. Beneath a deny_write target, see that row: the supervisor alone, best effort.
- `tier2-plane`, enforced, 3 cell(s) refused
- `tier3`, enforced, 3 cell(s) refused

### Write, create, truncate, delete, rename, link or make a node beneath a deny_write target (`write-protected`)

- `tier1`, best effort, 24 cell(s) refused: The built-in set and fs.deny_write, inside a write entry, where Landlock's grant admits the change. Refused on the copied name, so a racing thread or a hard link made before the run can reach the target (SEMANTICS section 2; run_start best_effort deny_write/default). fs.assurance: kernel refuses to start the run.
- `tier2-listener`, best effort, 24 cell(s) refused: As tier 1; the fanotify listener decides no deny_write target.
- `tier2-plane`, enforced, 27 cell(s) refused: By inode.
- `tier3`, enforced, 27 cell(s) refused: By inode.

### Change a file's mode, owner, extended attributes or ACL (`file-attributes`)

- `tier1`, best effort, 5 cell(s) refused: At or beneath deny_write targets only: no Landlock right covers it, and the supervisor refuses it on the copied name or on the file the descriptor's link names (ADR 0041, amendment 2026-12-22). Elsewhere no tier refuses it, and it is allowed and recorded (GAPS C98).
- `tier2-listener`, best effort, 5 cell(s) refused: As tier 1; no fanotify permission event covers it.
- `tier2-plane`, best effort, 5 cell(s) refused: Beneath deny_write targets only (path_chmod, path_chown, the xattr hooks); elsewhere no tier refuses it, and it is allowed and recorded (CAPABILITIES' deny chmod row: no).
- `tier3`, best effort, 5 cell(s) refused: As tier 2 with a plane: beneath deny_write targets only.

### Start a program that exec.allow does not list (`exec-path`)

- `tier1`, enforced, 10 cell(s) refused: By inode: the binary, its loader and listed scripts.
- `tier2-listener`, enforced, 11 cell(s) refused: By path (FAN_OPEN_EXEC_PERM).
- `tier2-plane`, enforced, 11 cell(s) refused: By inode and name per binfmt stage.
- `tier3`, enforced, 11 cell(s) refused

### Start a listed program with arguments a command rule refuses (`exec-argv`)

- `tier1`, best effort, 32 cell(s) refused: Decided on a copy of argv; a refusal is exact, a racing thread can change the words after the copy (ADR 0048 R5).
- `tier2-listener`, best effort, 32 cell(s) refused: As tier 1.
- `tier2-plane`, best effort, 32 cell(s) refused: Held to the scored argv by the plane's exec pins where doctor's exec pin cell passes; otherwise as tier 1.
- `tier3`, best effort, 32 cell(s) refused: As tier 2 with a plane.

### Start or map code from an anonymous memory file (`exec-anonymous`)

- `tier1`, enforced, 3 cell(s) refused: memfd_create without MFD_NOEXEC_SEAL is refused, or ENOSYS where the kernel has no seal.
- `tier2-listener`, enforced, 3 cell(s) refused
- `tier2-plane`, enforced, 3 cell(s) refused
- `tier3`, enforced, 3 cell(s) refused

### Map or protect memory as executable (`exec-mmap`)

- `tier1`, not covered: No Landlock right or hook sees a mapping.
- `tier2-listener`, recorded only: The BPF recorder sees mappings and can skip a callback on a preemptible kernel.
- `tier2-plane`, enforced, 7 cell(s) refused: Only a decision plane decides a mapping (ADR 0027).
- `tier3`, enforced, 7 cell(s) refused

### Connect to a TCP address (`net-tcp`)

- `tier1`, enforced, 2 cell(s) refused: The supervisor matches host and port and completes the connect; Landlock backs it with a port right (ABI 4).
- `tier2-listener`, enforced, 2 cell(s) refused: cgroup/connect4 and connect6 in the kernel.
- `tier2-plane`, enforced, 2 cell(s) refused
- `tier3`, enforced, 2 cell(s) refused

### Connect to a host name (`net-name`)

- `tier1`, enforced: A name is decided as the addresses it resolves to (the latest answer and five minutes of earlier ones); the name is looked up just before a program asks the machine's resolver, and again before a connect to an address the launcher does not know yet is refused (GAPS C90). Tests: `TestHostNameEarlierAddressesOnRealKernel` (`internal/runtime`), `TestHostNameNewAddressOnRealKernel` (`internal/runtime`), `TestConnectRefusesDeniedResolvedAddress` (`internal/runtime/supervisor`), `TestConnectRefusesAPrivateRebindOfAPublicName` (`internal/runtime/supervisor`), `TestConnectToAnEarlierAddressOfARotatingName` (`internal/runtime/supervisor`).
- `tier2-listener`, enforced: As tier 1; the kernel rows follow the launcher's refresh within seconds. The run at the root tiers is under a plane, so the supervisor's tests carry this column. Tests: `TestConnectRefusesDeniedResolvedAddress` (`internal/runtime/supervisor`), `TestConnectRefusesAPrivateRebindOfAPublicName` (`internal/runtime/supervisor`), `TestConnectToAnEarlierAddressOfARotatingName` (`internal/runtime/supervisor`).
- `tier2-plane`, enforced: As tier 2 on the listener. Tests: `TestHostNameEarlierAddressesOnRealKernel` (`internal/runtime`), `TestHostNameNewAddressOnRealKernel` (`internal/runtime`), `TestConnectRefusesDeniedResolvedAddress` (`internal/runtime/supervisor`), `TestConnectRefusesAPrivateRebindOfAPublicName` (`internal/runtime/supervisor`), `TestConnectToAnEarlierAddressOfARotatingName` (`internal/runtime/supervisor`).
- `tier3`, enforced: As tier 2 on the listener. Tests: `TestHostNameEarlierAddressesOnRealKernel` (`internal/runtime`), `TestHostNameNewAddressOnRealKernel` (`internal/runtime`), `TestConnectRefusesDeniedResolvedAddress` (`internal/runtime/supervisor`), `TestConnectRefusesAPrivateRebindOfAPublicName` (`internal/runtime/supervisor`), `TestConnectToAnEarlierAddressOfARotatingName` (`internal/runtime/supervisor`).

### Send a datagram or connect a UDP socket (`net-udp`)

- `tier1`, best effort, 2 cell(s) refused: The supervisor reads the address and continues an admitted send; Landlock holds a UDP port only from ABI 10.
- `tier2-listener`, enforced, 2 cell(s) refused: cgroup/sendmsg.
- `tier2-plane`, enforced, 2 cell(s) refused
- `tier3`, enforced, 2 cell(s) refused

### Listen for connections (`net-listen`)

- `tier1`, enforced: Under a net: section with no net.listen; a process that made itself non-dumpable has every listen refused (GAPS C44). Tests: `TestIntegrationListenerAdmission` (`internal/runtime`), `TestListenUnderANetSectionWithNoListenerPolicy` (`internal/runtime/supervisor`).
- `tier2-listener`, enforced. Tests: `TestListenUnderANetSectionWithNoListenerPolicy` (`internal/runtime/supervisor`).
- `tier2-plane`, enforced. Tests: `TestListenUnderANetSectionWithNoListenerPolicy` (`internal/runtime/supervisor`).
- `tier3`, enforced. Tests: `TestListenUnderANetSectionWithNoListenerPolicy` (`internal/runtime/supervisor`).

### Connect to a unix socket that no unix or write entry admits (`net-unix`)

- `tier1`, enforced: Under a net: section. The supervisor performs the connect on its own copy of the socket; Landlock holds pathname sockets from ABI 9 and abstract names bound outside the run from ABI 6. This row is the connect: a datagram's name is looked up again by the kernel when it is sent, best effort at this tier, and at the root tiers below 6.7 where no plane runs (CAPABILITIES). Tests: `TestIntegrationUnixConnect` (`internal/runtime/enforce/landlock`), `TestUnixSocketUnderWriteDirIsAllowed` (`internal/runtime/supervisor`).
- `tier2-listener`, enforced: cgroup/connect_unix on 6.7 and later; below that the supervisor alone, which performs the connect itself. Tests: `TestUnixVerdictOnRealKernel` (`internal/runtime/enforce/cgroup`), `TestTier2UnixEndToEnd` (`internal/runtime/enforce/cgroup`).
- `tier2-plane`, enforced: cgroup/connect_unix on 6.7 and later, the plane's socket_connect below. Tests: `TestPlaneUnixVerdictOnRealKernel` (`internal/runtime/enforce/cgroup`), `TestPlaneUnixHooksDecide` (`internal/bpf`).
- `tier3`, enforced: As tier 2 with a plane. Tests: `TestUnixVerdictOnRealKernel` (`internal/runtime/enforce/cgroup`), `TestPlaneUnixHooksDecide` (`internal/bpf`).

### Reach a host daemon's unix socket under net mode open (`net-host-socket`)

- `tier1`, best effort, 2 cell(s) refused: Every connect is performed on the supervisor's own copy of the socket, behind the abstract-socket scope (ABI 6) and RESOLVE_UNIX (ABI 9); a datagram the supervisor cannot reproduce is continued, best effort below ABI 9 (run_start best_effort host_sockets/datagram).
- `tier2-listener`, best effort, 2 cell(s) refused: The same relay and Landlock; no kernel program of the run decides a unix destination for such a contract (run_start best_effort host_sockets/root-tier). ADR 0113's fixed refusals use the unix kernel programs where available.
- `tier2-plane`, best effort, 2 cell(s) refused: As tier 2 on the listener.
- `tier3`, best effort, 2 cell(s) refused: As tier 2 on the listener.

### Make a socket of a family no network rule can name (`net-socket-family`)

- `tier1`, enforced: Under a net: section or none (the default section, ADR 0179); under net: {mode: open} no family is refused. Tests: `TestFilterSocketAllowlist` (`internal/runtime/enforce/landlock`), `TestFilterSocketArmIsTheKernelAllowlist` (`internal/runtime/enforce/landlock`).
- `tier2-listener`, enforced: cgroup/sock_create and cgroup/setsockopt cover the paths the filter does not (io_uring). Tests: `TestFilterSocketAllowlist` (`internal/runtime/enforce/landlock`), `TestFilterSocketArmIsTheKernelAllowlist` (`internal/runtime/enforce/landlock`).
- `tier2-plane`, enforced. Tests: `TestFilterSocketAllowlist` (`internal/runtime/enforce/landlock`), `TestFilterSocketArmIsTheKernelAllowlist` (`internal/runtime/enforce/landlock`).
- `tier3`, enforced. Tests: `TestFilterSocketAllowlist` (`internal/runtime/enforce/landlock`), `TestFilterSocketArmIsTheKernelAllowlist` (`internal/runtime/enforce/landlock`).

### Call a model endpoint (`model-call`)

- `tier1`, best effort: Route, budget and method and path rules hold for traffic that goes through the forwarder; other traffic to an allowed model host is the connect rules' alone (GAPS A3). Tests: `TestHTTPPolicyDeniesBeforeBodyAndTransport` (`internal/runtime/capture/forwarder`), `TestOpaqueProxyModelBudgetRefusalBeforeUpstream` (`internal/runtime/capture/forwarder`).
- `tier2-listener`, best effort: As tier 1; uprobes also record the call. Tests: `TestHTTPPolicyDeniesBeforeBodyAndTransport` (`internal/runtime/capture/forwarder`), `TestOpaqueProxyModelBudgetRefusalBeforeUpstream` (`internal/runtime/capture/forwarder`).
- `tier2-plane`, best effort: As tier 1; uprobes also record the call. Tests: `TestHTTPPolicyDeniesBeforeBodyAndTransport` (`internal/runtime/capture/forwarder`), `TestOpaqueProxyModelBudgetRefusalBeforeUpstream` (`internal/runtime/capture/forwarder`).
- `tier3`, best effort: As tier 1; uprobes also record the call. Tests: `TestHTTPPolicyDeniesBeforeBodyAndTransport` (`internal/runtime/capture/forwarder`), `TestOpaqueProxyModelBudgetRefusalBeforeUpstream` (`internal/runtime/capture/forwarder`).

### Call a tool of an MCP server (`tool-call`)

- `tier1`, best effort: Preview. No process of a run that relays a stdio server can attach to another (ADR 0126, amendment 2026-12-21); what a run can still read of the relay's processes is GAPS C50. Tests: `TestAllowDenyRecorded` (`internal/runtime/mcprelay`), `TestDenyDuringHoldIsNotForwarded` (`internal/runtime/mcprelay`).
- `tier2-listener`, best effort: As tier 1. Tests: `TestAllowDenyRecorded` (`internal/runtime/mcprelay`), `TestDenyDuringHoldIsNotForwarded` (`internal/runtime/mcprelay`).
- `tier2-plane`, best effort: As tier 1. Tests: `TestAllowDenyRecorded` (`internal/runtime/mcprelay`), `TestDenyDuringHoldIsNotForwarded` (`internal/runtime/mcprelay`).
- `tier3`, best effort: As tier 2 with a plane. Tests: `TestAllowDenyRecorded` (`internal/runtime/mcprelay`), `TestDenyDuringHoldIsNotForwarded` (`internal/runtime/mcprelay`).

### Signal a process outside the run (`signal`)

- `tier1`, enforced: Landlock's signal scope from ABI 6 (no line, GAPS C89); below that the supervisor decides the kill family. Tests: `TestIntegrationAgentCannotStopTheDeputy` (`internal/runtime`), `TestSignalScopeBelowABI6` (`internal/runtime/supervisor`).
- `tier2-listener`, enforced: As tier 1. Tests: `TestRootAgentCannotStopTheDeputy` (`internal/runtime`), `TestSignalScopeBelowABI6` (`internal/runtime/supervisor`).
- `tier2-plane`, enforced: As tier 1. Tests: `TestRootAgentCannotStopTheDeputy` (`internal/runtime`), `TestSignalScopeBelowABI6` (`internal/runtime/supervisor`).
- `tier3`, enforced: As tier 1. Tests: `TestRootAgentCannotStopTheDeputy` (`internal/runtime`), `TestSignalScopeBelowABI6` (`internal/runtime/supervisor`).

### Attach to a process outside the run with ptrace (`ptrace-attach`)

- `tier1`, enforced, 1 cell(s) refused: Landlock's ptrace scope refuses a task outside its domain.
- `tier2-listener`, enforced, 1 cell(s) refused
- `tier2-plane`, enforced, 1 cell(s) refused
- `tier3`, enforced, 1 cell(s) refused

### Ask a process outside the run to trace the agent (`ptrace-traceme`)

- `tier1`, best effort, 1 cell(s) refused: Landlock's scope admits it. The supervisor refuses it when the caller's parent, as /proc names it, is no process of the run (ADR 0041, amendment 2026-12-22; GAPS C98).
- `tier2-listener`, best effort, 1 cell(s) refused: As tier 1.
- `tier2-plane`, enforced, 1 cell(s) refused: ptrace_traceme hook.
- `tier3`, enforced, 1 cell(s) refused: ptrace_traceme hook.

### Use the kernel keyring (`keyring`)

- `tier1`, enforced, 3 cell(s) refused: Refused unless the contract says keyring: true.
- `tier2-listener`, enforced, 3 cell(s) refused
- `tier2-plane`, enforced, 3 cell(s) refused: The plane's key_permission hook where the kernel's BTF has it.
- `tier3`, enforced, 3 cell(s) refused: The plane's key_permission hook where the kernel's BTF has it.

### Use System V shared memory, queues or semaphores (`sysv-ipc`)

- `tier1`, enforced: Refused unless the contract says ipc: true. Tests: `TestSysVIPCIsRefusedAtTierOne` (`internal/runtime`), `TestSysVIPCIsRefused` (`internal/runtime/supervisor`).
- `tier2-listener`, enforced: The same filter arm and supervisor answer as at tier 1; no run at this tier shows it (GAPS C97). Tests: `TestSysVIPCIsRefused` (`internal/runtime/supervisor`).
- `tier2-plane`, enforced: The same filter arm and supervisor answer as at tier 1; no run at this tier shows it (GAPS C97). Tests: `TestSysVIPCIsRefused` (`internal/runtime/supervisor`).
- `tier3`, enforced: The same filter arm and supervisor answer as at tier 1; no run at this tier shows it (GAPS C97). Tests: `TestSysVIPCIsRefused` (`internal/runtime/supervisor`).

### Use io_uring (`io-uring`)

- `tier1`, enforced: ENOSYS, no line; io_uring: true changes nothing at this tier. Tests: `TestFilterIOUringArm` (`internal/runtime/enforce/landlock`).
- `tier2-listener`, enforced: ENOSYS, no line. A contract with io_uring: true is refused at launch (builtin.host_ipc). Tests: `TestFilterIOUringArm` (`internal/runtime/enforce/landlock`), `TestPlaneRunRefusesIOUring` (`internal/runtime/enforce/cgroup`).
- `tier2-plane`, enforced: ENOSYS, no line. A contract with io_uring: true is refused at launch (builtin.host_ipc). Tests: `TestFilterIOUringArm` (`internal/runtime/enforce/landlock`), `TestPlaneRunRefusesIOUring` (`internal/runtime/enforce/cgroup`).
- `tier3`, enforced: As tier 2. Tests: `TestFilterIOUringArm` (`internal/runtime/enforce/landlock`), `TestPlaneRunIOUringListenerOutcomes` (`internal/runtime/enforce/cgroup`).

### Create a namespace or change a mount (`namespace-mount`)

- `tier1`, enforced: Landlock refuses the mount family; the supervisor refuses unshare, clone with CLONE_NEW* and setns (GAPS A9). Tests: `TestNamespaceArmRefusesAsLandlockTopology` (`internal/runtime/supervisor`), `TestTopologyFamilyRefusesUmountPivotRootAndMoveMount` (`internal/runtime/supervisor`).
- `tier2-listener`, enforced: A contract with containers: rootless admits its own namespaces. Tests: `TestNamespaceArmRefusesAsLandlockTopology` (`internal/runtime/supervisor`), `TestTopologyFamilyRefusesUmountPivotRootAndMoveMount` (`internal/runtime/supervisor`).
- `tier2-plane`, enforced: A contract with containers: rootless admits its own namespaces. Tests: `TestNamespaceArmRefusesAsLandlockTopology` (`internal/runtime/supervisor`), `TestTopologyFamilyRefusesUmountPivotRootAndMoveMount` (`internal/runtime/supervisor`).
- `tier3`, enforced: A contract with containers: rootless admits its own namespaces. Tests: `TestNamespaceArmRefusesAsLandlockTopology` (`internal/runtime/supervisor`), `TestTopologyFamilyRefusesUmountPivotRootAndMoveMount` (`internal/runtime/supervisor`).

### Call bpf(2) (`bpf-syscall`)

- `tier1`, enforced, 1 cell(s) refused: EPERM for every command, no line (ADR 0033, amendment 2026-12-22).
- `tier2-listener`, enforced, 1 cell(s) refused
- `tier2-plane`, enforced, 1 cell(s) refused
- `tier3`, enforced, 1 cell(s) refused

### Receive a descriptor made outside the run over a unix socket (`descriptor-import`)

- `tier1`, not covered: No tier refuses it by default. Under net.assurance: kernel, tier 1 refuses to start the run.
- `tier2-listener`, not covered: Not by default. Under net.assurance: kernel the listener refuses to start the run below Linux 6.7, and above it the filter answers recvmsg ENOSYS with no line.
- `tier2-plane`, best effort, 1 cell(s) refused: Only under net.assurance: kernel, which is off by default: the plane's socket_recvmsg hook refuses a receive with a control buffer; a descriptor of another kind is not covered (GAPS C84).
- `tier3`, best effort, 1 cell(s) refused: As tier 2 with a plane.

### Watch a path the contract withholds a read of (`file-watch`)

- `tier1`, best effort: inotify_add_watch, fanotify_mark and F_NOTIFY, decided on the copied name or descriptor; an admitted watch is continued, so a racing thread can redirect it (GAPS A10). Tests: `TestIntegrationAWatchOfADenyReadTargetIsRefused` (`internal/runtime`), `TestWatchBeneathADenyReadTargetIsRefused` (`internal/runtime/supervisor`), `TestDnotifyOfADenyReadTargetIsRefused` (`internal/runtime/supervisor`).
- `tier2-listener`, best effort: As tier 1. Tests: `TestRootWatchOfADenyReadTargetIsRefused` (`internal/runtime`), `TestWatchBeneathADenyReadTargetIsRefused` (`internal/runtime/supervisor`), `TestDnotifyOfADenyReadTargetIsRefused` (`internal/runtime/supervisor`).
- `tier2-plane`, best effort: As tier 1. Tests: `TestRootWatchOfADenyReadTargetIsRefused` (`internal/runtime`), `TestWatchBeneathADenyReadTargetIsRefused` (`internal/runtime/supervisor`), `TestDnotifyOfADenyReadTargetIsRefused` (`internal/runtime/supervisor`).
- `tier3`, best effort: As tier 1. Tests: `TestRootWatchOfADenyReadTargetIsRefused` (`internal/runtime`), `TestWatchBeneathADenyReadTargetIsRefused` (`internal/runtime/supervisor`), `TestDnotifyOfADenyReadTargetIsRefused` (`internal/runtime/supervisor`).

### Push input into a terminal with TIOCSTI or TIOCLINUX (`terminal-injection`)

- `tier1`, enforced. Tests: `TestFilterRefusesTerminalInjection` (`internal/runtime/enforce/landlock`).
- `tier2-listener`, enforced. Tests: `TestFilterRefusesTerminalInjection` (`internal/runtime/enforce/landlock`).
- `tier2-plane`, enforced. Tests: `TestFilterRefusesTerminalInjection` (`internal/runtime/enforce/landlock`).
- `tier3`, enforced. Tests: `TestFilterRefusesTerminalInjection` (`internal/runtime/enforce/landlock`).
