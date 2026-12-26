// SPDX-License-Identifier: AGPL-3.0-only

// Package agentdiff compares immutable compiled contracts family by family. It is a Layer 0 specification package beside
// agent's compiler output types. It performs no evaluation, I/O, name resolution, path lookup or kernel operation, so the
// dashboard can link it without linking the decision engine (ADR 0100).
//
// What a reader must know:
//
//   - Compare returns every family's direction: Unchanged, Narrowed, Widened with the entries newly admitted by that
//     family, or CannotClassify. Widened includes mixed additions and removals; Swapped marks the Widened family that also gives something up. A family is an independent component of
//     the final contract: a grant may still meet another family's refusal. Callers must show every CannotClassify change
//     and require explicit confirmation for it and for every widening; it is never a safe composition. Fold gives the one
//     direction a set of results has, and a family that cannot be ordered is mixed, never narrowing.
//   - Rows is the exhaustive ownership matrix. TestFamilyCoverage walks RuleTable and every Contract field, public or
//     private, and rejects a missing or duplicate row; TestClassifiedFieldCoverage checks the fields of types whose
//     custom classifiers normalize or order members. A new field needs a row decision before it can be silently ignored.
//     Source positions, raw spelling, timestamps and filesystem labels are presentation facts, not rows. Contract.Command
//     has its own row, since argument changes need review even when they compile to the same image grant.
//   - Classified rows: filesystem write subtrees and read refusals (fsrefusals.go), deny_write and approval entries (a
//     refusal that goes together with all it was needed for opens nothing; what it leaves open is what the sentence
//     names, openplaces.go), program image grants, destinations and destination approvals (CIDR unions and transport containment), inherited
//     environment names, wall duration, network ceilings (absent differs from an explicit zero), approval settings,
//     credential injection, read recording, process privilege flags, and the command rules (commands.go), ordered only
//     where the conditions there move every exec's decision one way, the tool lists of an MCP server both tables declare
//     alike (tools.go), the requests the forwarder sends (requests.go), and the names and record types two brokers alike in
//     all else answer (lookups.go). Changed resolution guarantees, grant expiry deadlines, approval hold modes and a change
//     between auto and off are presented for review. Environment values never enter a comparison message.
//   - The index finds, fsCovers, execCovers and netCovers decide. A row is not held against every row of the other
//     table: index.go looks up the rows at its place and at the places above it, or with its destination's key, and
//     those functions say whether one of them covers it, so the work grows with the rows. Two answers come from the
//     index alone, whether a row of another list lies between two rows and whether several address ranges together
//     hold one. TestTheIndexGivesTheAnswerOfEveryPair holds all of it to the comparison of every pair
//     (reference_test.go), and TestCompareWorkGrowsWithTheRows counts the rows read. The compiles before a comparison
//     are not counted, so none of this says that a preview ends in time.
//   - Unclassified rows (listed by Rows, ADR 0156): the rest of filesystem protection, non-wall limits, listeners,
//     ingress, proxy, gate, live controls, assurance, capture, launch grants, built-in refusals, compile and
//     machine context, models and reserved declarations. Every changed field in them is visible as CannotClassify.
//   - The types of the per-entry compiled fact (Entry, EntryFact, Side, Verdict; entryfacts.go): the verdict each table gives an
//     entry's own place, Allows, Asks, Refuses or Unknown (never a guess). They are here because they travel in the
//     draft-compile helper's result; internal/policy/entryfact makes the facts, from the decision core's verdicts.
//   - The row table is the seed of ADR 0153's composition check (customisation within the general contract in every
//     family). Extend this matrix rather than creating a second comparison; the relation is not yet proved for the
//     unclassified families.
//
// Imports: standard library pure packages, pkg/spec/agent, pkg/spec/backend (the tiers' names),
// pkg/policy/dnspolicy (the broker's lists) and pkg/policy/mcptool (the relay's decision of one tool name).
// Must not import: internal/, pkg/policy/evaluate, os, io, net, syscall,
// golang.org/x/sys or any package that evaluates decisions or performs I/O.
package agentdiff
