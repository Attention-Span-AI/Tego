// SPDX-License-Identifier: AGPL-3.0-only

package record

import "slices"

// The values of RunStartPayload.EnvFilter (SEMANTICS §9), and the bound of EnvDropped.
const (
	// EnvFilterPass is a contract with env.pass: the agent got the names it lists and env.keep's.
	EnvFilterPass = "pass"
	// EnvFilterCredentials is a contract with no env.pass: every inherited variable but those that look like
	// credentials and env.keep does not name.
	EnvFilterCredentials = "credentials"
	// EnvFilterWhole is a contract Tego generated (tego watch or tego adopt without --boundary): every variable.
	EnvFilterWhole = "whole"
	// MaxEnvDropped bounds run_start.env_dropped.
	MaxEnvDropped = 64
)

// IsEnvName reports whether name is an environment variable's name as the record holds one (EnvNamePattern).
func IsEnvName(name string) bool { return envNameRe.MatchString(name) }

// validateEnvFilter checks run_start.env_filter, env_dropped and env_dropped_more: a known filter; dropped names only
// under EnvFilterCredentials, each an environment variable's name, sorted and none twice, at most MaxEnvDropped; a
// count of the others that is not negative (the names past the cap, and a name that is no EnvNamePattern name, which
// the list never holds since a name can be any bytes the launcher was given).
func (p *RunStartPayload) validateEnvFilter() error {
	const f = "run_start.env_filter"
	switch p.EnvFilter {
	case "", EnvFilterPass, EnvFilterCredentials, EnvFilterWhole:
	default:
		return fieldErr("env-filter", f, "%q is not %s, %s or %s", p.EnvFilter, EnvFilterPass, EnvFilterCredentials, EnvFilterWhole)
	}
	if (len(p.EnvDropped) > 0 || p.EnvDroppedMore != 0) && p.EnvFilter != EnvFilterCredentials {
		return fieldErr("env-filter", "run_start.env_dropped", "dropped variables under env_filter %q", p.EnvFilter)
	}
	if len(p.EnvDropped) > MaxEnvDropped {
		return fieldErr("env-filter", "run_start.env_dropped", "%d names, more than %d", len(p.EnvDropped), MaxEnvDropped)
	}
	for _, n := range p.EnvDropped {
		if !envNameRe.MatchString(n) {
			return fieldErr("env-filter", "run_start.env_dropped", "an entry is not a variable name matching %s (the entry is not shown)", EnvNamePattern)
		}
	}
	if !slices.IsSorted(p.EnvDropped) || len(slices.Compact(slices.Clone(p.EnvDropped))) != len(p.EnvDropped) {
		return fieldErr("env-filter", "run_start.env_dropped", "the names are not sorted, each once")
	}
	if p.EnvDroppedMore < 0 {
		return fieldErr("env-filter", "run_start.env_dropped_more", "a negative count")
	}
	return nil
}
