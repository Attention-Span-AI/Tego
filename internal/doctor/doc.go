// SPDX-License-Identifier: AGPL-3.0-only

// Package doctor checks the machine and reports in plain sentences. It runs the nine probes of R27 in their fixed order
// and derives the highest reachable tier, what each tier above it is missing, and the one line that would fix it, built
// from the machine's own values:
//
//	D1 kernel version against the per-mechanism minimums (docs/ARCHITECTURE.md §14)
//	D2 BTF: every kernel type and member the embedded objects read through CO-RE
//	D3 cgroup v2 delegation: a writable delegated subtree, a scratch cgroup, cgroup.kill, subtree_control
//	D4 the Landlock ABI
//	D5 a real seccomp NEW_LISTENER filter with ADDFD on a throwaway locked thread, and Yama's ptrace_scope
//	D6 the active LSM list, and as root a counting BPF LSM program behind it (activation is silent, §10)
//	D7 a fresh load and link of the embedded program at every tier-2 hook, the decision plane's mode probe (one row
//	   per hook per mode, run in a scratch cgroup: plane.go, planeprobe.go), and capture's uprobe programs
//	D8 fanotify permission marks, and a FAN_DENY that must refuse the probe's own open
//	D9 swap
//
// What a reader must know:
//
//   - A probe answers with a Result (OK false plus a one-line fix), never a Go error: a missing capability is an
//     answer. A probe that needs privilege it lacks says "requires root to test" (§6 E18) and is marked Skipped; OK
//     stays false either way, because neither has established the capability.
//   - Nothing survives a call: no pin (I7), no cgroup, no fanotify mark, no probe child, no thread carrying D5's filter.
//     D5's thread is never the main thread, and D5 returns only once it has ended (seccomp.go).
//   - `tego doctor` gets its report from Run, which probes everything afresh. `tego run` gets it from ForRun, which
//     probes only the tiers its selection can reach (Reach) and, at reach cgroup as root, keeps D7's tier-2 rows and D8's
//     answer in a root-owned cache under /run/tego (runcache.go, runcache_flight.go, machinecache.go). Report.Probe is
//     the backend.Probe internal/runtime/enforce turns into a run's backend.
//   - The probes establish capability, never soundness: a kernel with a fixed hole in a mechanism Tego enforces with
//     passes every probe, and no userspace code can close that. It is left to D8's documentation, not turned into a
//     kernel-version check, which would fail every distribution that backports.
//
// Imports: standard library, golang.org/x/{sys/unix,net/bpf}, github.com/cilium/ebpf (D7's own
// program loads), internal/bpf (the embedded objects D7 loads, and bpf_hash for the run-probe cache's key),
// internal/platform/proc (every plane-probe process start), internal/platform/startphase (the run-probe phase
// timings), internal/platform/kernelconfig (shared running-kernel config reader), internal/platform/sys,
// internal/platform/tomoyo (fresh held-open facts), internal/policy/decide (the known answers' plane rows),
// internal/runtime/cgroup, internal/runtime/enforce (Buildable and Select), internal/runtime/enforce/cgroup
// (UnixConnectSupported, and the known answers' ProbeRows), internal/shellword (the binary's path in the
// `sudo <path> doctor` fix line), pkg/spec/{agent,backend,config,identity}.
// Must not import: internal/check.
package doctor
