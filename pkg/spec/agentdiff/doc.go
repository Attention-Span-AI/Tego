// SPDX-License-Identifier: Apache-2.0

// Package agentdiff compares immutable compiled contracts family by family. It is a Layer 0 specification package beside
// agent's compiler output types. It performs no evaluation, I/O, name resolution, path lookup or kernel operation, so the
// dashboard can link it without linking the decision engine (ADR 0100).
//
// What a reader must know:
//
//   - Compare returns every family's direction: Unchanged, Narrowed, Widened with the entries newly admitted by that
//     family, or CannotClassify. Widened includes mixed additions and removals. A family is an independent component of
//     the final contract: a grant may still meet another family's refusal. Callers must show every CannotClassify change
//     and require explicit confirmation for it and for every widening; it is never a safe composition. Fold gives the one
//     direction a set of results has, and a family that cannot be ordered is mixed, never narrowing.
//   - Rows is the exhaustive ownership matrix. TestFamilyCoverage walks RuleTable and every Contract field, public or
//     private, and rejects a missing or duplicate row; TestClassifiedFieldCoverage checks the fields of types whose
//     custom classifiers normalize or order members. A new field needs a row decision before it can be silently ignored.
//     Source positions, raw spelling, timestamps and filesystem labels are presentation facts, not rows. Contract.Command
//     has its own row, since argument changes need review even when they compile to the same image grant.
//   - Classified rows: filesystem write subtrees and read refusals (fsrefusals.go), deny_write and approval entries,
//     program image grants, destinations and destination approvals (CIDR unions and transport containment), inherited
//     environment names, wall duration, network ceilings (absent differs from an explicit zero), approval settings,
//     credential injection, read recording and process privilege flags. Changed resolution guarantees, grant expiry
//     deadlines, approval hold modes and a change between auto and off are presented for review. Environment values never
//     enter a comparison message.
//   - Unclassified rows (listed by Rows, ADR 0156): the rest of filesystem protection, program arguments, non-wall
//     limits, listeners, ingress, DNS, proxy, HTTP, gate, live controls, assurance, capture, launch grants, built-in
//     refusals, compile and machine context, MCP, models and reserved declarations. Every changed field in them is
//     visible as CannotClassify.
//   - The row table is the seed of ADR 0153's composition check (customisation within the general contract in every
//     family). Extend this matrix rather than creating a second comparison; the relation is not yet proved for the
//     unclassified families.
//
// Imports: standard library pure packages and pkg/spec/agent.
// Must not import: internal/, pkg/policy/evaluate, os, io, net, syscall,
// golang.org/x/sys or any package that evaluates decisions or performs I/O.
package agentdiff
