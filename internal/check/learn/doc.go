// SPDX-License-Identifier: AGPL-3.0-only

// Package learn is C9 learn mode (docs/FEATURES.md, with E65): it reads what a finished run did, from its ledger, and
// proposes a boundary contract that allows that and no more, for a person to review. It is deterministic over the
// record, calls no model, and never removes fs.deny_read: the built-in list is left to apply.
//
// A Learner takes the run's events one at a time (Add) and answers with a Proposal (Proposal), whose Text is the
// proposed file, loaded again and compared with the proposal before it is handed out (readback.go). Nothing here
// does I/O: internal/cli reads the ledger and writes the file, so the whole of the choosing is a function of the events
// and Options.
//
// What is proposed, and what never is:
//
//   - command is the run's, from run_start.
//   - fs.write is the directories under the workspace (the run's working directory unless told otherwise) the run
//     wrote to, never a broader one and never one that is or holds tego's own state, plus /dev/null and /dev/tty
//     when the run opened them. A write outside the workspace is reported, not allowed.
//   - exec.allow is the distinct programs the run started, except the agent's own first one.
//   - net.allow is the TCP and UDP endpoints the run connected to, as addresses: the record holds the address a
//     program connected to, never the name it asked for. Where a net.allow entry that names a host allowed a connect,
//     the line holds that name, and the proposal writes the name once for all its addresses. A proposal that allows
//     an address says first (AddressWarning) that a later run can be refused: one name has several addresses, a
//     program picks among them anew each run, and they change. The person can name the service instead (Options.Hosts,
//     tego learn --allow-host, allowhost.go): the caller looks each name up and hands in its answer, and every address
//     the run reached that the answer holds is written as the name, on the run's protocols and ports. A name is never
//     chosen by learn and never found by a reverse lookup; one that covers nothing, answers with a private address the
//     run did not reach, or answers with an address the leak rule withheld refuses the proposal (HostError). An address
//     no name may stand for (the built-in classes and the machine config's ranges, Options.DeniedResolved) stays an
//     address. Dangerous endpoints are never allowed, only reported: the D-Bus buses, systemd's private socket,
//     gpg-agent and the SSH agents, the X server, the container daemons, and suspicious runtime, multiplexer, editor and state paths that may overlap ADR 0113's built-ins.
//     The recording lacks the enforcing context, so learn advises checking on the agent's machine without
//     claiming that a built-in certainly refuses those paths.
//   - limits are suggested in comments from the run's resource peaks, never written as a limit.
//
// A place successfully contacted next to a successful open of a secret for reading is not allowed (leak.go): the dashboard's "secret read,
// then send" verdict, read from the same lines below the control layer, leaves such an address out and says so; the
// rule goes by names and closeness and has limits, which leak.go and the proposal state. The optional learn key
// preserves the exact withheld TCP/UDP endpoints through compile, as editable history, never a permission. The dashboard, which holds a
// verdict of its own, turns it off with Options.LeaveLeaksToCaller. The proposal also says what it leaves open: env (it
// writes no env.pass, only env.keep with the sign-in variables of an agent the agent table knows, and the temporary
// folder's env.set) and reads.
//
// The record is the agent's own behaviour, so every string taken from it is checked before it is written into the
// proposal: one that is not a plain path or endpoint is reported, never copied into a list, and a comment that names one
// is one line whatever the name holds (render.go, comment).
//
// Imports: internal/agentknow, internal/check/mirror, internal/check/secretpath, internal/check/syslookup, pkg/spec
// Must not import: internal/runtime
package learn
