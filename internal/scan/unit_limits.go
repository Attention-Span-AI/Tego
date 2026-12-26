// SPDX-License-Identifier: AGPL-3.0-only

package scan

// These bounds are at least ten times the measured stock layout maxima in
// testdata/unit-layouts/README.md. The total includes overflow lookahead and
// a minimum slot per listing attempt. Missing directories consume no entries.
const (
	unitDirectoryEntries = 4096
	unitDirectoryCount   = 1024
	unitTotalEntries     = 4096
	unitLineBytes        = 8192
	unitTokenLimit       = 4096
	unitExecLimit        = 128
	unitArgumentLimit    = 256
)

// unitAliasLinks is how many alias links a unit name may pass through before its final regular file. systemd's
// unit_ids_map_get follows eight names, the last being the regular file; a longer chain does not load, so it is
// unresolved, not a resource limit.
const unitAliasLinks = 7
