// SPDX-License-Identifier: AGPL-3.0-only

// Package runact is what the dashboard does to a live run, by the same paths the terminal commands use.
//
//   - Answer answers one held request as `tego approve|deny <run> <ask_id>` do (always as `--always` does; Alternate is
//     `tego alternate --file`, ADR 0057, with the CLI's link-free opener ported here since internal/runtime/ask is not
//     linkable). askclient.Launcher verifies the run's live launcher through its lock and keeps its pidfd; askclient.Answer
//     refuses a server whose SO_PEERCRED pid is not that launcher's. The broker writes the answer line before it replies.
//   - Stop is the smallest equivalent of internal/cli's runStop that tego-control may link (TestControlLinksNoEngine):
//     the same lock probe and verified pidfd (runlock), the same stop marker (ledger.PlaceNewFileThen) with no grace in
//     it, then SIGTERM through the pidfd. The launcher keeps the machine's stop_grace and records reason=stopped. It does
//     not do the orphan sweep, an adoption's release or a root stop's rearm of tier-2 build timers; the launcher's own
//     stop_grace timer still kills a run that does not end.
//   - Block, Blocks, BlockUntil (ADR 0125) and Live add, remove and list a running run's live blocks in the overlay
//     (internal/liveblock) that the launcher polls and the supervisor enforces. Their refusals are liveblock's own
//     checks and words, so the dashboard and `tego block|unblock|lift|grant|restore` answer alike; a run that has ended
//     is refused. Pause writes a pause or resume into the same overlay (pause.go).
//   - Lift and Restore (lift.go) ask the launcher of an Adjustable run to allow, or refuse again, one fence entry. A lift
//     carries a MAC under the run's key and is refused to a caller inside a run, to a Locked run and outside the fence;
//     a restore narrows and is allowed from inside. CheckLoosening refuses the live switches outside the overlay (an MCP
//     tool, a model route) on a run no launcher holds (ErrNotRunning) or a Locked run (ErrLocked), and fails closed: a
//     lock that cannot be probed counts as held, a run_start not readable yet is ErrStarting.
//   - SelfGoverned (governed.go) is this process's own answer to "outside every run?" (internal/platform/peer.Self). A
//     writer that would widen a run refuses with ErrGoverned unless it is outside, and a cgroup it cannot judge refuses
//     too: an agent could unshare a cgroup namespace to look like a container. A governed agent may tighten a run, never
//     loosen it.
//
// Alternate-file opens and browser-supplied live-block path resolution run in the bounded own-image filesystem helper
// through internal/control/pathcheck.
//
// Imports: internal/control/pathcheck, internal/contracts, the standard library, internal/askclient, internal/check/livestatus, internal/runlock, internal/ledger, internal/liveblock, internal/runscope, internal/platform/peer, pkg/spec/askproto, pkg/spec/record, internal/platform/sys, golang.org/x/sys/unix.
// Must not import: the engine (internal/runtime, internal/policy, internal/bpf, internal/cli).
package runact
