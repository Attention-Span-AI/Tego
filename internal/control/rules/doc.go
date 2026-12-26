// SPDX-License-Identifier: AGPL-3.0-only

// Package rules is the dashboard's rule service: the seam between the pages (internal/control/web, which decides and
// writes nothing itself and imports neither internal/ledger nor internal/check) and the code that reads a run's line and
// writes its contract (internal/rulefile, internal/check/rule), the same code `tego rule` writes through. It returns
// plain values the pages render.
//
//   - ActOn: "make this a rule" from one line of a run: every action at every scope, the picked change and, with a
//     confirm, its write. ActReq carries the base the preview showed, the runs to "also apply now" and, for anything but
//     a narrowing, the preview's acknowledgement (ack.go). A view may carry the read model's offset of the line
//     (ActReq.Hint, rulefile.FindAtIn); a write ignores it and reads the line from the start.
//   - Contracts: the bounded set of contract files the dashboard may change (those a run recorded as its
//     contract_source, and those the journal records as set up here that no run ran yet), each passing every rulefile
//     guard and named by an opaque Ref, never a path from the browser.
//   - PlanNew, CreateNew and DescribeNew (new.go): "Set up a new agent", from presets and a project folder
//     (internal/setup, the code `tego rules create` writes through) or a finished run's least-privilege proposal,
//     written to <dir>/agent.yaml by rulefile.Create, never over a file, and journaled.
//   - PlanChange and ApplyChange are one structured edit (rule.ApplyEdits); PlanRaw and ApplyRaw are a free edit of the
//     full text, confirmed explicitly; Revert undoes a journal entry. A save-eligible preview is kept as one review
//     of exact bytes, destination, directory identity, dependency digests and compiled result, with a fresh 192-bit
//     identity in its acknowledgement; it lives 30 minutes, is claimed once, and a save writes exactly those bytes,
//     never rebuilding the proposal. A lost draft asks for review again.
//   - A draft is compared family by family with pkg/spec/agentdiff before a save: widened families list new grants,
//     families it cannot order need explicit review. The comparison links no decision engine (ADR 0100,
//     TestControlLinksNoEngine).
//
// Reads, plans, compiles and writes run in the bounded own-image filesystem helper (internal/contracts) through
// internal/control/pathcheck; the helper's environment is empty and caller identity, bases and config cross as explicit
// data. A deadline abandons the worker; a catalogue failure keeps the ledger-only source entries and disables changes
// with the cannot-tell reason. A write that was asked and not answered in time is a *LostAnswer (lost.go): it may have
// been made, it is never asked again here, and Became says from the file and its journal whether it was. Draft
// compiles use internal/control/draftcompile and internal/nextrun, offline; a preview then names the host names its
// change adds that do not resolve here (Unresolved, hosts.go). These are warnings, never refusals.
//
// Imports: pkg/spec/agentdiff, the standard library, gopkg.in/yaml.v3, golang.org/x/sys/unix, internal/check/rule, internal/check/inforce,
// internal/check/livestatus,
// internal/contracts, internal/control/pathcheck, internal/setup, pkg/spec/identity, internal/control/rulesview,
// internal/control/runact, internal/liveblock (Kind and Normalize only; writes go through runact), internal/ledger,
// internal/control/draftcompile, internal/nextrun, internal/profilesrc, internal/registry, internal/rulefile, internal/runlock, pkg/spec/agent, pkg/spec/backend,
// pkg/spec/config, pkg/spec/record.
// Must not import: the engine (internal/runtime, internal/policy, internal/bpf, internal/cli), internal/control/web.
package rules
