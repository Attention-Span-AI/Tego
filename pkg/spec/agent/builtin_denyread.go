// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"slices"
	"strings"
)

// BuiltInDenyRead is the built-in deny_read list (SEMANTICS §1) as paths relative to the home, a copy: what every
// contract that does not say `deny_read: []` refuses reading beyond its own entries (the .env scan aside,
// IsBuiltInEnvName). A rule editor reads it to tell whether an fs.ask_read entry it adds relaxes one of these
// refusals into a question (ADR 0057 D4), which is a widening, not a narrowing; a caller that writes contracts
// (internal/setup) says when an entry it adds reaches one of them.
func BuiltInDenyRead() []string { return slices.Clone(builtInDenyRead) }

// keptLoginRows is where `tego setup` keeps an agent's own login, under the home: a row beneath it is for one agent.
const keptLoginRows = ".local/share/tego/"

// keptLogin reports whether p is a row of the built-in list that one agent's rules may open.
func (b *fsBuilder) keptLogin(p string) bool {
	return strings.HasPrefix(p, filepath.Join(b.k.o.home, keptLoginRows)+"/")
}

// keptLoginOpened reports whether this contract is the one such a row, p, was made for: a write entry of the top-level
// contract file names that very folder. The agent reads and renews its login there, so the row leaves this contract's
// list and no other's. A wider entry does not open it, and one in a profile stays a contradiction, as for a .env file
// (envWriteDrop): a profile cannot remove a built-in protection.
func (b *fsBuilder) keptLoginOpened(p string) bool {
	return b.keptLogin(p) && b.topLevelWrite(b.k.resolve(p)) >= 0
}
