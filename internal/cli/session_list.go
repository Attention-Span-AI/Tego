// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/check/status"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// cmdSessionList is `tego session list [--json]`: one line per session. --json is tego status --all --json, so a script
// reads the shape it already knows.
func cmdSessionList() Command {
	var asJSON bool
	return Command{
		Name:    "session list",
		Summary: "list sessions",
		Usage:   "[--json]",
		Flags:   func(fs *flag.FlagSet) { fs.BoolVar(&asJSON, "json", false, "print tego status --all --json") },
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego session list: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if asJSON {
				return delegate(ctx, stdout, stderr, "status", "--all", "--json")
			}
			return listSessions(ctx, stdout, stderr)
		},
	}
}

// delegate runs another tego command in this process, the way Main would.
func delegate(ctx context.Context, stdout, stderr io.Writer, argv ...string) int {
	code, _ := dispatch(ctx, append([]string{"tego"}, argv...), stdout, stderr, commands())
	return code
}

// verbMachine loads the machine config for a verb, printing its diagnostics; nil after printing why it could not.
func verbMachine(verb string, stderr io.Writer) *config.Machine {
	m, cds, err := loadMachine(config.TrustWarn)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		message(stderr, "", 0, 0, "tego "+verb+": machine config: "+err.Error(), identity.CodeConfigUntrusted)
		return nil
	}
	return m
}

// allSessions is every run under the ledger root, oldest first, as tego status --all reads them; runs it cannot read
// are reported to the caller.
func allSessions(ctx context.Context, m *config.Machine) (string, []*status.Snapshot, error) {
	root, err := ledgerRootOf(m)
	if err != nil {
		return "", nil, err
	}
	snaps, err := status.DeriveAll(ctx, root, time.Now())
	return root, snaps, err
}

// sessionRunning reports whether a session is still going.
func sessionRunning(s *status.Snapshot) bool {
	return !s.Ended && s.St != status.Done && s.St != status.NeverStarted && s.St != status.Lost
}

func listSessions(ctx context.Context, stdout, stderr io.Writer) int {
	m := verbMachine("session list", stderr)
	if m == nil {
		return identity.ExitError
	}
	root, snaps, err := allSessions(ctx, m)
	var damaged []string
	var rootRuns []*ledger.OtherOwnerError
	bad := 0
	if err != nil {
		damaged, rootRuns, bad = unreadableSessions(err, len(snaps) > 0, stderr)
		if len(snaps) == 0 && bad > 0 {
			return identity.ExitError
		}
	}
	if len(snaps) == 0 && len(rootRuns) > 0 {
		writeRootRuns(stdout, rootRuns)
		return identity.ExitOK
	}
	if len(snaps) == 0 {
		fmt.Fprintln(stdout, "No sessions yet. Start one: tego run AGENT")
		return identity.ExitOK
	}
	if err := writeSessionTable(ctx, stdout, root, snaps, damaged); err != nil {
		message(stderr, "", 0, 0, "tego session list: "+err.Error(), codeIO)
		return identity.ExitError
	}
	writeRootRuns(stdout, rootRuns)
	if bad > 0 {
		return identity.ExitError
	}
	return identity.ExitOK
}

// unreadableSessions names the runs the listing could not read. A run that cannot be read (a record with a segment
// missing, a torn middle line, an EACCES) is one damaged session, not a failed listing: it is named with the reason,
// the others are listed, and the exit is 125 because the table is missing a run (as `tego status --all` does). Only
// when there is nothing to list is the listing itself the failure. damaged are the ids it could name, rootRuns the
// runs that are root's (listed as that, no fault of the listing), bad how many it said on stderr.
func unreadableSessions(err error, listed bool, stderr io.Writer) (damaged []string, rootRuns []*ledger.OtherOwnerError, bad int) {
	for _, e := range joinedErrors(err) {
		if listed && errors.Is(e, os.ErrNotExist) {
			continue // a run directory with no record recorded nothing
		}
		if o, ok := ledger.AsOtherOwner(e); ok {
			rootRuns = append(rootRuns, o)
			continue
		}
		message(stderr, "", 0, 0, "tego session list: "+e.Error(), codeIO)
		bad++
		if id, _, ok := strings.Cut(e.Error(), ": "); ok && ledger.IsRunID(id) {
			damaged = append(damaged, id)
		}
	}
	return damaged, rootRuns, bad
}

// writeSessionTable writes a row for each session, then one for each damaged one.
func writeSessionTable(ctx context.Context, stdout io.Writer, root string, snaps []*status.Snapshot, damaged []string) error {
	pauses := runPauses(root, snaps)
	now := time.Now()
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tAGENT\tSTATUS\tSTARTED\tBLOCKED")
	for _, s := range snaps {
		state := "ended"
		switch {
		case sessionRunning(s) && pauses[s.Run].Paused:
			state = "paused"
		case sessionRunning(s):
			state = "running"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", record.Printable(sessionName(s.Agent, s.Run)), record.Printable(s.Agent), state, startedAgo(s.Run, now),
			blockedCount(ctx, filepath.Join(root, s.Run)))
	}
	for _, id := range damaged {
		fmt.Fprintf(tw, "%s\t-\tdamaged\t%s\t\n", record.Printable(id), startedAgo(id, now))
	}
	return tw.Flush()
}

// startedAgo is how long before now the run was started, from its id, or "" when the id carries no time.
func startedAgo(run string, now time.Time) string {
	if t := runMinted(run); !t.IsZero() {
		return shortAge(now.Sub(t)) + " ago"
	}
	return ""
}

// blockedCount is how many actions Tego refused in a session, as its receipt counts them; "" when its record cannot
// be read.
func blockedCount(ctx context.Context, dir string) string {
	r, err := ledger.OpenReader(dir)
	if err != nil {
		return ""
	}
	defer func() { _ = r.Close() }()
	r.SkipNewerVersions()
	rc, err := receipt.Compute(ctx, r, receipt.Options{})
	if err != nil {
		return ""
	}
	return fmt.Sprint(rc.Refusals.Total)
}
