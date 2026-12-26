// SPDX-License-Identifier: AGPL-3.0-only

// Package nameentry is the pure part of ADR 0043's name entries: which final component of a glob is one, how a final
// name matches it (ASCII-folded), the key the plane's name map holds it under, its prefilter lead, and the caps a run's
// table holds. The contract's compiler (pkg/spec/agent) keeps its rules here, and a key it writes is the key the kernel
// looks up.
//
// Imports: the standard library only.
// Must not import: anything else; pkg/spec/agent imports it.
package nameentry
