// SPDX-License-Identifier: AGPL-3.0-only

package devnames

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Repository is the part of a ledger root the search reads: the ids of its runs, and one run's reader.
type Repository interface {
	IDs(ctx context.Context) ([]string, error)
	Open(ctx context.Context, id string) (*ledger.Reader, error)
}

// Bounds of the search. A run that has been looked for and not found past them is said to be unread, never to have done nothing.
const (
	// MaxRunsScanned bounds the runs opened to find the last run of a contract in a folder.
	MaxRunsScanned = 400
	// MaxWriterRuns bounds the runs read for a write to a dev shell's files, newest first.
	MaxWriterRuns = 60
	// maxEventsPerRun bounds the events read in one run for such a write.
	maxEventsPerRun = 500_000
)

// Previous is the last run of a contract in a folder, the names it bound in store folders and the places it found the
// others in.
type Previous struct {
	RunID string
	Start time.Time
	Bound []record.ExecBound
	// Elsewhere is run_start.exec_bound_elsewhere: empty for a run of a build that did not write it and for a run on a
	// machine with no store, so an empty list says nothing about where its names were found.
	Elsewhere []record.ExecElsewhere
}

// FindPrevious is the newest run in repo whose run_start names contract as its contract file and cwd as its working
// folder, nil when none of the newest MaxRunsScanned runs does. A run whose record Tego cannot read is skipped. A run
// written before the record held exec_bound is the last run too, with nothing bound: the names it bound are unknown.
func FindPrevious(ctx context.Context, repo Repository, contract, cwd string) (*Previous, error) {
	ids, err := repo.IDs(ctx)
	if err != nil {
		// A listing cut short holds the oldest runs first: taking one of them for the last run would name the wrong run.
		return nil, err
	}
	slices.SortFunc(ids, func(a, b string) int { return ledger.CompareRunIDs(b, a) })
	for i, id := range ids {
		if i == MaxRunsScanned || ctx.Err() != nil {
			break
		}
		start, ts, ok := readStart(ctx, repo, id)
		if !ok || start.Cwd != cwd || start.ContractSource == nil || start.ContractSource.Path != contract {
			continue
		}
		return &Previous{RunID: id, Start: ts, Bound: start.ExecBound, Elsewhere: start.ExecBoundElsewhere}, nil
	}
	return nil, nil
}

// readStart is run id's first line decoded as a run_start.
func readStart(ctx context.Context, repo Repository, id string) (record.RunStartPayload, time.Time, bool) {
	var p record.RunStartPayload
	r, err := repo.Open(ctx, id)
	if err != nil {
		return p, time.Time{}, false
	}
	defer func() { _ = r.Close() }()
	for e, err := range r.Iter() {
		if err != nil || e.Kind != record.KindRunStart || e.DecodePayload(&p) != nil {
			return p, time.Time{}, false
		}
		return p, e.TS, true
	}
	return p, time.Time{}, false
}

// Writer is a run that wrote some of the files a dev shell is built from, and which.
type Writer struct {
	RunID string
	Files []string
}

// shellFiles are the files a Nix dev shell is made from (the same six pkg/spec/agent warns about).
var shellFiles = []string{"flake.nix", "flake.lock", "shell.nix", "default.nix", ".envrc", "devenv.nix"}

// Writers are the runs in repo, from the one named since to the newest, that wrote one of the shell's files in cwd or a
// folder above it, oldest first. truncated is true when more runs lay between than MaxWriterRuns, so the newest were read and
// the older ones were not.
func Writers(ctx context.Context, repo Repository, since, cwd string) (found []Writer, truncated bool) {
	ids, err := repo.IDs(ctx)
	if err != nil {
		return nil, true
	}
	ids = slices.DeleteFunc(ids, func(id string) bool { return ledger.CompareRunIDs(id, since) < 0 })
	slices.SortFunc(ids, func(a, b string) int { return ledger.CompareRunIDs(b, a) })
	if len(ids) > MaxWriterRuns {
		ids, truncated = ids[:MaxWriterRuns], true
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return found, true
		}
		if files := shellFilesWritten(ctx, repo, id, cwd); len(files) > 0 {
			found = append(found, Writer{RunID: id, Files: files})
		}
	}
	slices.Reverse(found)
	return found, truncated
}

// fsLine is the part of an fs line this search reads.
type fsLine struct {
	Op      string `json:"op"`
	Path    string `json:"path"`
	Path2   string `json:"path2"`
	Flags   int    `json:"flags"`
	Created bool   `json:"created"`
	Errno   int    `json:"errno"`
}

// The open flags of a write, the same on every architecture Tego runs on: O_WRONLY, O_RDWR, O_TRUNC and O_APPEND.
const writeOpenFlags = 0o1 | 0o2 | 0o1000 | 0o2000

// shellFilesWritten are the names of the shell's files in cwd or above that run id wrote, created, replaced, moved in or
// removed with a verdict that let it happen, sorted.
func shellFilesWritten(ctx context.Context, repo Repository, id, cwd string) []string {
	r, err := repo.Open(ctx, id)
	if err != nil {
		return nil
	}
	defer func() { _ = r.Close() }()
	var files []string
	n := 0
	for e, err := range r.Iter() {
		if err != nil || n == maxEventsPerRun || ctx.Err() != nil {
			break
		}
		n++
		if e.Kind != record.KindFS || e.Verdict == record.VerdictRefused || e.Verdict == record.VerdictAsk {
			continue
		}
		var l fsLine
		if json.Unmarshal(e.Payload, &l) != nil || l.Errno != 0 {
			continue
		}
		for _, p := range touched(l) {
			if name, ok := shellFileAbove(p, cwd); ok && !slices.Contains(files, name) {
				files = append(files, name)
			}
		}
	}
	slices.Sort(files)
	return files
}

// touched are the paths line l changed: the file an open for writing or a truncate or an unlink names, both ends of a rename,
// what a link or symlink made.
func touched(l fsLine) []string {
	switch l.Op {
	case record.FSOpen:
		if l.Created || l.Flags&writeOpenFlags != 0 {
			return []string{l.Path}
		}
	case record.FSTruncate, record.FSUnlink, record.FSSymlink:
		return []string{l.Path}
	case record.FSRename:
		return []string{l.Path, l.Path2}
	case record.FSLink:
		return []string{l.Path2}
	}
	return nil
}

// shellFileAbove reports whether p is one of the shell's files directly in cwd or in a folder above it, and names it.
func shellFileAbove(p, cwd string) (string, bool) {
	name := filepath.Base(p)
	if !slices.Contains(shellFiles, name) || !filepath.IsAbs(p) {
		return "", false
	}
	dir := filepath.Dir(filepath.Clean(p))
	return name, dir == cwd || strings.HasPrefix(cwd, strings.TrimSuffix(dir, "/")+"/")
}
