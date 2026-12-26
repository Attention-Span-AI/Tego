// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// installLine is the line that installs the latest release of Tego.
const installLine = "curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh"

// readText is err as a person reads it after a failed read of a run's record: the plain sentence for a record written by
// a newer Tego (newerRecordWords), else the error as it is. A newer Tego's record carries the code [newer-record] (the
// code warnNewer uses for the lines of a newer record version) and never [ledger-corrupt], and its exit status is 125, the
// status of every record this Tego cannot read (R25: Tego's own error). It is not 1: that says a record does not check out,
// and this one is whole; a check of it (events --verify) is "not checked", as the dashboard's chain check reads it.
func readText(err error) string {
	if rev, by, ok := record.NewerRecord(err); ok {
		return newerRecordWords(rev, by, buildInfo(debug.ReadBuildInfo).Tego)
	}
	return err.Error()
}

// newerRecordWords says that a record was written by a newer Tego than the one reading it: both builds when they are
// known, the revisions, and the line that updates. A release candidate's record is not what "latest" installs, so the
// sentence points at the install guide's lines then.
func newerRecordWords(revision int, by, mine string) string {
	var b strings.Builder
	b.WriteString("this record was written by a newer Tego")
	if by != "" {
		fmt.Fprintf(&b, " (%s)", record.Printable(by))
	}
	fmt.Fprintf(&b, ", and this one (%s) reads records up to revision %d; this record is revision %d. It is not damaged. ",
		record.Printable(orUnknown(mine)), record.Minor, revision)
	fmt.Fprintf(&b, "Update Tego, then read it again: %s", installLine)
	if strings.Contains(by, "-") {
		b.WriteString(" (that build is a release candidate: docs/INSTALL.md has the line for it)")
	}
	return b.String()
}

func orUnknown(s string) string {
	if s == "" {
		return "version not known"
	}
	return s
}
