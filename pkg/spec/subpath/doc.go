// SPDX-License-Identifier: AGPL-3.0-only

// Package subpath answers whether a path is a folder or lies inside it, by the path's text: whole components after
// cleaning both, so /a/bc is not inside /a/b and /a/b/../c is not either. It follows no link and reads nothing.
//
// pkg/spec/agent.Covers is the same test for a path already known clean, which it does not clean again: the decision
// path asks it. A caller that must also find a folder by its links (internal/registry, internal/realtego) resolves
// them itself.
//
// Imports: the standard library only.
// Must not import: anything under internal/ or pkg/ (a leaf, like pkg/spec/identity).
package subpath
