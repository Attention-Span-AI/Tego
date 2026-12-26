// SPDX-License-Identifier: AGPL-3.0-only

package record

import "strings"

// DirNamesSuffix is the marker a line's rule carries for a read-open of a directory at or beneath a deny_read entry
// that tier landlock enforces, in a run that does not hold its reads: the ruleset's enumerated ancestors hold READ_DIR,
// which Landlock inherits, so the kernel lets the directory be opened and listed, and its line is allow by the entry
// with this marker (SEMANTICS §1, "A deny_read directory's names and activity"; public issue 161). Such an open read
// the directory's names and no file's contents.
const DirNamesSuffix = " (directory: names visible, contents refused)"

// NamesOnly reports whether a line's rule says the open read a directory's names only (DirNamesSuffix). A contract
// entry's name ends in "]", so no declared entry carries the marker.
func NamesOnly(rule string) bool { return strings.HasSuffix(rule, DirNamesSuffix) }
