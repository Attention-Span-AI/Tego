// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"slices"
	"strings"
)

// BoundName is a bare exec.allow name and the file the run's PATH bound it to, as the rule spells it (the PATH folder and
// the name, not the target of a link).
type BoundName struct {
	Name string
	File string
}

// BareBindings are the files the run's PATH bound each bare exec.allow name to, sorted by name. A path entry, a pattern,
// a package: entry, a file only a wrapper's walk or a fence derived, and a rule of another source (the command, an MCP
// server, a helper) is no bare exec.allow name and is not listed.
func (rt *RuleTable) BareBindings() []BoundName {
	var out []BoundName
	for _, r := range rt.Exec {
		if r.Raw == "" || strings.Contains(r.Raw, "/") || r.IsDir || r.Derived != nil || r.Fence || r.Runtime != "" ||
			!slices.Contains(strings.Split(r.Source, ","), ExecSourceAllow) {
			continue
		}
		out = append(out, BoundName{Name: r.Raw, File: r.Path})
	}
	slices.SortFunc(out, func(a, b BoundName) int { return strings.Compare(a.Name, b.Name) })
	return slices.CompactFunc(out, func(a, b BoundName) bool { return a.Name == b.Name })
}

// StoreBindings are the BareBindings whose file lies in a /nix/store folder that the run's PATH names directly, as one of
// its absolute elements: the folders a Nix dev shell builds from its own packages. A name found in a system or user
// profile (a link outside the store), in a relative or empty element, or in the project is not listed.
func (rt *RuleTable) StoreBindings() []BoundName {
	if rt.PATH == "" {
		return nil
	}
	dirs := strings.Split(rt.PATH, ":")
	return slices.DeleteFunc(rt.BareBindings(), func(b BoundName) bool {
		d := filepath.Dir(b.File)
		return !strings.HasPrefix(d, NixStore+"/") || !slices.Contains(dirs, d)
	})
}
