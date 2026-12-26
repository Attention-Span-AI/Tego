// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"regexp"
	"slices"
)

const (
	// MaxStartOptions bounds run_start.start_options.
	MaxStartOptions = 16
	// StartOptionPattern is one entry of run_start.start_options: a long option, with a value of a few lower-case
	// letters where it takes one. No path, no number and no free text fits it.
	StartOptionPattern = `^--[a-z][a-z-]{0,31}(=[a-z]{1,16})?$`
)

var startOptionRe = regexp.MustCompile(StartOptionPattern)

// validateStartOptions checks run_start.start_options: at most MaxStartOptions entries, each matching
// StartOptionPattern, none twice.
func (p *RunStartPayload) validateStartOptions() error {
	if p.StartOptions == nil {
		return nil
	}
	const f = "run_start.start_options"
	opts := *p.StartOptions
	if len(opts) > MaxStartOptions {
		return fieldErr("start-options", f, "%d options, more than %d", len(opts), MaxStartOptions)
	}
	for i, o := range opts {
		if !startOptionRe.MatchString(o) {
			return fieldErr("start-options", f, "entry %d is not an option matching %s (the entry is not shown)", i, StartOptionPattern)
		}
		if slices.Contains(opts[:i], o) {
			return fieldErr("start-options", f, "entry %d is listed twice", i)
		}
	}
	return nil
}
