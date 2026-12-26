// SPDX-License-Identifier: AGPL-3.0-only

// Package credshape says what looks like a credential: an environment variable's name (Name) or value (Value), and
// the vendor token formats and private key header the dashboard's mask also hides (Tokens, PrivateKeyHeader). It is
// the one list: a run drops the variables it matches before the agent starts (SEMANTICS §9, ADR 0067), compile names
// them, and internal/control/linewords masks the same shapes in a shown command line.
//
// A value matches only when the whole value is one shape, never when it merely contains one: a PATH that holds a folder
// named like a token must never be dropped.
//
// Imports: the standard library only.
// Must not import: anything of this module; pkg/spec/agent, internal/runtime and internal/control/linewords import it.
package credshape
