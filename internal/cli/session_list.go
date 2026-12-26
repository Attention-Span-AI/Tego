// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// listedEnded is how many ended sessions the list shows, the newest, beside every one that is still going.
const listedEnded = 20

// cmdSessionList is `tego session list [--all] [--json]`: one line per session. --json is tego status --all --json, so a
// script reads the shape it already knows.
func cmdSessionList() Command {
	var all, asJSON bool
	return Command{
		Name:    "session list",
		Summary: "list sessions",
		Usage:   "[--all] [--json]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&all, "all", false, fmt.Sprintf("list every session, not only the running ones and the newest %d", listedEnded))
			fs.BoolVar(&asJSON, "json", false, "print tego status --all --json")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego session list: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if asJSON {
				return delegate(ctx, stdout, stderr, "status", "--all", "--json")
			}
			return listSessions(ctx, all, stdout, stderr)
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

// session is what a list and a question about running sessions need of one run: the first and the last line of its record
// and its lock say it, so the answer does not take longer as records grow.
type session struct {
	Run, Agent string
	State      ledger.RunState
}

func (s session) running() bool { return s.State == ledger.StateRunning }

// allSessions is every run under the ledger root, oldest first; runs it cannot read are reported to the caller.
func allSessions(ctx context.Context, m *config.Machine) (root string, sessions []session, err error) {
	root, err = ledgerRootOf(m)
	if err != nil {
		return "", nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return root, nil, nil // no run has ever been recorded here
		}
		return root, nil, fmt.Errorf("read ledger root: %w", err)
	}
	var unread []error
	for _, e := range entries {
		if !e.IsDir() || !ledger.IsRunID(e.Name()) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return root, nil, err
		}
		s, err := lookAtSession(filepath.Join(root, e.Name()))
		if err != nil {
			unread = append(unread, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		sessions = append(sessions, s)
	}
	slices.SortFunc(sessions, func(a, b session) int { return ledger.CompareRunIDs(a.Run, b.Run) })
	return root, sessions, errors.Join(unread...)
}

// lookAtSession is the session of the run directory dir.
func lookAtSession(dir string) (session, error) {
	s := session{Run: filepath.Base(dir)}
	r, err := ledger.OpenReader(dir)
	if err != nil {
		return s, err
	}
	defer func() { _ = r.Close() }()
	r.SkipNewerVersions()
	if s.State, err = r.State(); err != nil {
		return s, ledger.WithModeAdvice(dir, err)
	}
	for e, err := range r.Iter() {
		if err != nil {
			return s, err
		}
		s.Agent = e.Agent
		break
	}
	return s, nil
}

func listSessions(ctx context.Context, all bool, stdout, stderr io.Writer) int {
	m := verbMachine("session list", stderr)
	if m == nil {
		return identity.ExitError
	}
	root, sessions, err := allSessions(ctx, m)
	var damaged []string
	var rootRuns []*ledger.OtherOwnerError
	bad := 0
	if err != nil {
		damaged, rootRuns, bad = unreadableSessions(err, len(sessions) > 0, stderr)
		if len(sessions) == 0 && bad > 0 {
			return identity.ExitError
		}
	}
	if len(sessions) == 0 && len(rootRuns) > 0 {
		writeRootRuns(stdout, rootRuns)
		return identity.ExitOK
	}
	if len(sessions) == 0 {
		fmt.Fprintln(stdout, "No sessions yet. Start one: tego run AGENT")
		return identity.ExitOK
	}
	shown := sessions
	if !all {
		shown = newestSessions(sessions, listedEnded)
	}
	unread, err := writeSessionTable(ctx, stdout, stderr, root, shown, damaged)
	if err != nil {
		message(stderr, "", 0, 0, "tego session list: "+err.Error(), codeIO)
		return identity.ExitError
	}
	if n := len(sessions) - len(shown); n > 0 {
		fmt.Fprintf(stdout, "\n%d older %s not shown. To list all: tego session list --all\n", n, pluralWord(n, "session is", "sessions are"))
	}
	writeRootRuns(stdout, rootRuns)
	if bad+unread > 0 {
		return identity.ExitError
	}
	return identity.ExitOK
}

// newestSessions is every running session of sessions and the newest ended others, in the order they have there.
func newestSessions(sessions []session, ended int) []session {
	var out []session
	for _, s := range slices.Backward(sessions) {
		if !s.running() {
			if ended == 0 {
				continue
			}
			ended--
		}
		out = append(out, s)
	}
	slices.Reverse(out)
	return out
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

// sessionRow is what a session's row says beyond the session itself. err is why its record does not read to its end.
type sessionRow struct {
	paused  bool
	refused int
	err     error
}

// sessionRows reads the record of each session, several at a time.
func sessionRows(ctx context.Context, root string, sessions []session) []sessionRow {
	rows := make([]sessionRow, len(sessions))
	ledger.ForEach(len(sessions), func(i int) { rows[i] = sessionRowOf(ctx, filepath.Join(root, sessions[i].Run), sessions[i]) })
	return rows
}

func sessionRowOf(ctx context.Context, dir string, s session) (row sessionRow) {
	r, err := ledger.OpenReader(dir)
	if err != nil {
		return sessionRow{err: err}
	}
	defer func() { _ = r.Close() }()
	r.SkipNewerVersions()
	if row.refused, row.err = receipt.CountRefused(ctx, r); row.err == nil && s.running() {
		row.paused = readPause(dir, s.Run).Paused
	}
	return row
}

// writeSessionTable writes a row for each session, then one for each damaged one, and returns how many of the sessions it
// found damaged itself, which it names on stderr.
func writeSessionTable(ctx context.Context, stdout, stderr io.Writer, root string, sessions []session, damaged []string) (unread int, err error) {
	rows := sessionRows(ctx, root, sessions)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tAGENT\tSTATUS\tSTARTED\tBLOCKED")
	for i, s := range sessions {
		row, state := rows[i], "ended"
		if row.err != nil {
			message(stderr, "", 0, 0, "tego session list: "+s.Run+": "+row.err.Error(), codeIO)
			unread++
			damaged = append(damaged, s.Run)
			continue
		}
		blocked := strconv.Itoa(row.refused)
		switch {
		case row.paused:
			state = "paused"
		case s.running():
			state = "running"
		case s.State == ledger.StateEmpty:
			blocked = ""
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", record.Printable(sessionName(s.Agent, s.Run)), record.Printable(s.Agent), state, startedAgo(s.Run, now), blocked)
	}
	for _, id := range damaged {
		fmt.Fprintf(tw, "%s\t-\tdamaged\t%s\t\n", record.Printable(id), startedAgo(id, now))
	}
	return unread, tw.Flush()
}

// startedAgo is how long before now the run was started, from its id, or "" when the id carries no time.
func startedAgo(run string, now time.Time) string {
	if t := runMinted(run); !t.IsZero() {
		return shortAge(now.Sub(t)) + " ago"
	}
	return ""
}
