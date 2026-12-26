// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// validateExecBound checks run_start's exec_bound and exec_bound_omitted (MinorAskResolverPath, ADR 0174 D20): refused
// below the revision [below-minor]; at most MaxExecBound items, each a bare name and the absolute, clean path of a file in a
// /nix/store folder, printable and at most MaxExecBoundText bytes, no name twice, the items sorted by name (a writer's
// order, so two records of one binding are the same bytes); and a negative count of omitted names refused. A count with no list
// is valid: every name was left out.
func (p *RunStartPayload) validateExecBound() error {
	const f = "run_start.exec_bound"
	if err := belowMinor(f, len(p.ExecBound) > 0 || p.ExecBoundOmitted != 0, p.RecordMinor, MinorAskResolverPath); err != nil {
		return err
	}
	if p.ExecBoundOmitted < 0 {
		return fieldErr("exec-bound", "run_start.exec_bound_omitted", "a negative count of omitted names")
	}
	if len(p.ExecBound) > MaxExecBound {
		return fieldErr("exec-bound", f, "%d names, more than %d", len(p.ExecBound), MaxExecBound)
	}
	for i, b := range p.ExecBound {
		switch {
		case !plainText(b.Name) || strings.Contains(b.Name, "/"):
			return fieldErr("exec-bound", f, "name %q is not a bare printable name of at most %d bytes", b.Name, MaxExecBoundText)
		case !plainText(b.File) || !path.IsAbs(b.File) || path.Clean(b.File) != b.File || !strings.HasPrefix(b.File, "/nix/store/"):
			return fieldErr("exec-bound", f, "file of %q is not a clean absolute path in /nix/store of at most %d bytes", b.Name, MaxExecBoundText)
		case i > 0 && p.ExecBound[i-1].Name >= b.Name:
			return fieldErr("exec-bound", f, "names are not sorted and unique at %q", b.Name)
		}
	}
	return nil
}

// validateExecBoundElsewhere checks run_start's exec_bound_elsewhere and exec_bound_elsewhere_omitted (MinorAskResolverPath, ADR
// 0174 D20): refused below the revision [below-minor]; at most MaxExecBound items, each a bare printable name and one of the
// three classes (never a path), no name twice, none also in exec_bound, the items sorted by name; and a negative count refused. A
// count with no list is valid: every name was left out.
func (p *RunStartPayload) validateExecBoundElsewhere() error {
	const f = "run_start.exec_bound_elsewhere"
	if err := belowMinor(f, len(p.ExecBoundElsewhere) > 0 || p.ExecBoundElsewhereOmitted != 0, p.RecordMinor, MinorAskResolverPath); err != nil {
		return err
	}
	if p.ExecBoundElsewhereOmitted < 0 {
		return fieldErr("exec-bound", "run_start.exec_bound_elsewhere_omitted", "a negative count of omitted names")
	}
	if len(p.ExecBoundElsewhere) > MaxExecBound {
		return fieldErr("exec-bound", f, "%d names, more than %d", len(p.ExecBoundElsewhere), MaxExecBound)
	}
	for i, b := range p.ExecBoundElsewhere {
		switch {
		case !plainText(b.Name) || strings.Contains(b.Name, "/"):
			return fieldErr("exec-bound", f, "name %q is not a bare printable name of at most %d bytes", b.Name, MaxExecBoundText)
		case b.Class != ExecClassSystem && b.Class != ExecClassYours && b.Class != ExecClassOther:
			return fieldErr("exec-bound", f, "class of %q is not %s, %s or %s", b.Name, ExecClassSystem, ExecClassYours, ExecClassOther)
		case i > 0 && p.ExecBoundElsewhere[i-1].Name >= b.Name:
			return fieldErr("exec-bound", f, "names are not sorted and unique at %q", b.Name)
		case slices.ContainsFunc(p.ExecBound, func(e ExecBound) bool { return e.Name == b.Name }):
			return fieldErr("exec-bound", f, "name %q is also in exec_bound", b.Name)
		}
	}
	return nil
}

// PlainExecBoundText reports whether s is text an exec_bound name or file may hold: 1 to MaxExecBoundText bytes of printable UTF-8.
func PlainExecBoundText(s string) bool { return plainText(s) }

// plainText reports whether s is 1 to MaxExecBoundText bytes of printable UTF-8.
func plainText(s string) bool {
	return s != "" && len(s) <= MaxExecBoundText && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}
