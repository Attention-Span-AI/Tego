// SPDX-License-Identifier: AGPL-3.0-only

package devnames

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	checkreceipt "github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// shellOwn are the file names that are a dev shell's own wherever a run changed one: what `nix develop`, `nix-shell`,
// direnv and devenv read to build the shell and what pins it.
var shellOwn = []string{"flake.nix", "flake.lock", "shell.nix", "default.nix", ".envrc", "devenv.nix", "devenv.yaml", "devenv.lock", "devshell.toml"}

// pinDirs are the folders whose sources.json pins a dev shell's inputs (niv's and npins').
var pinDirs = []string{"nix", "npins"}

// ShellChange is what one run changed of the files a dev shell is made from in one folder: the files, relative to Dir.
type ShellChange struct {
	Dir   string
	Names []string
	// Envrc is true when an .envrc is in Dir (or the run changed one there), so direnv may already have run what changed.
	Envrc bool
}

// ShellChanges are the files a run changed that a dev shell is made from, read from the receipt's own lists of the files it
// wrote, created, deleted and renamed (never a second count), one entry per folder, sorted by folder. A file counts when its
// name is one of shellOwn wherever it lies, when it is a sources.json in a nix or npins folder, or when it is a *.nix file under
// a shell folder: a folder that holds one of shellOwn now (the working folder or a folder above it up to the repository's
// root) or in which the run changed one. exists answers whether a file is there.
func ShellChanges(f receipt.Files, cwd string, exists func(string) bool) []ShellChange {
	var changed []string
	add := func(p string) {
		if !filepath.IsAbs(p) {
			return
		}
		if p = filepath.Clean(p); !slices.Contains(changed, p) {
			changed = append(changed, p)
		}
	}
	for _, list := range [][]string{f.Written, f.Created, f.Deleted} {
		for _, p := range list {
			add(p)
		}
	}
	for _, r := range f.Renamed {
		add(r.From)
		add(r.To)
	}
	var folders []string
	for _, p := range changed {
		if slices.Contains(shellOwn, filepath.Base(p)) && !slices.Contains(folders, filepath.Dir(p)) {
			folders = append(folders, filepath.Dir(p))
		}
	}
	// The folders above the working folder decide the folder of a *.nix or sources.json file, and only of those: a run that changed
	// none of them looks at no disk.
	if slices.ContainsFunc(changed, func(p string) bool { b := filepath.Base(p); return strings.HasSuffix(b, ".nix") || b == "sources.json" }) {
		for _, d := range shellFoldersAbove(cwd, exists) {
			if !slices.Contains(folders, d) {
				folders = append(folders, d)
			}
		}
	}
	// Longest folder first, so a file is grouped under the nearest one.
	slices.SortFunc(folders, func(a, b string) int { return len(b) - len(a) })
	nearest := func(dir string) string {
		for _, d := range folders {
			if dir == d || strings.HasPrefix(dir, strings.TrimSuffix(d, "/")+"/") {
				return d
			}
		}
		return ""
	}
	groups := map[string][]string{}
	for _, p := range changed {
		dir, base := filepath.Dir(p), filepath.Base(p)
		group := nearest(dir)
		switch {
		case slices.Contains(shellOwn, base):
			group = filepath.Dir(p)
		case base == "sources.json" && slices.Contains(pinDirs, filepath.Base(dir)):
			if group == "" {
				group = dir
			}
		case strings.HasSuffix(base, ".nix") && group != "":
		default:
			continue
		}
		rel, err := filepath.Rel(group, p)
		if err != nil {
			continue
		}
		groups[group] = append(groups[group], rel)
	}
	var out []ShellChange
	for dir, names := range groups {
		slices.Sort(names)
		out = append(out, ShellChange{Dir: dir, Names: names, Envrc: slices.Contains(names, ".envrc") || exists(filepath.Join(dir, ".envrc"))})
	}
	slices.SortFunc(out, func(a, b ShellChange) int { return strings.Compare(a.Dir, b.Dir) })
	return out
}

// shellFoldersAbove are the folders from cwd up to the repository's root (the folder holding .git; cwd alone when there is
// none) that hold one of shellOwn, nearest first.
func shellFoldersAbove(cwd string, exists func(string) bool) []string {
	if !filepath.IsAbs(cwd) {
		return nil
	}
	dirs := []string{cwd}
	for d := cwd; ; d = filepath.Dir(d) {
		if exists(filepath.Join(d, ".git")) {
			dirs = nil
			for e := cwd; ; e = filepath.Dir(e) {
				dirs = append(dirs, e)
				if e == d {
					break
				}
			}
			break
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	return slices.DeleteFunc(dirs, func(d string) bool {
		return !slices.ContainsFunc(shellOwn, func(n string) bool { return exists(filepath.Join(d, n)) })
	})
}

// Whether the contract of the run could write a dev shell's files.
const (
	// MayWriteUnknown: the caller cannot say (the dashboard reads a record, not a compile); a shell folder at or above the
	// run's working folder stands for it.
	MayWriteUnknown = iota
	MayWriteYes
	MayWriteNo
)

// ShellInput is what the lines about a run's dev-shell files read.
type ShellInput struct {
	Cwd   string
	Files receipt.Files
	// Why is why the record cannot answer, when the caller knows better than Files does (the run's record was off; its
	// summary could not be built; it lost events, LostWhy); "" lets Files say. A summary with no receipt passes empty Files and a Why.
	Why      string
	MayWrite int
	// Exists answers whether a file is there; nil reads the disk (Exists).
	Exists func(string) bool
}

// LostWhy is why a receipt's lists of changed files cannot be taken as complete when its record lost some events or cannot
// say whether it did ("" when no gap says so). A tier's declared blind spot is not a loss of this run and is not counted.
func LostWhy(gaps []receipt.CoverageGap) string {
	for _, g := range gaps {
		if g.Field == "record" && !g.DeclaredTierLimit() && (g.Code == receipt.CodeMissedActions || g.Code == receipt.CodeRecordUncertain) {
			return "its record lost, or may have lost, some events"
		}
	}
	return ""
}

// ShellLines are the words about the files a dev shell is made from, for a run that changed some or whose record cannot say
// whether it did: one sentence per folder (and one more, where an .envrc is, for direnv), or one sentence saying it cannot
// say. Nothing when the record answers and no such file changed, or when the record cannot answer and the run's contract could
// not write them. The sentences have no lead of their own; a caller adds its own.
func ShellLines(in ShellInput) []string {
	lines := shellLines(in)
	for i, l := range lines {
		// Names are quoted with their bytes, then the whole line is written as the views write any agent text: an escape for a
		// control, bidirectional or invalid byte, never a dropped one, so the sentence cannot name another folder than the run's.
		lines[i] = record.Printable(l)
	}
	return lines
}

func shellLines(in ShellInput) []string {
	exists := in.Exists
	if exists == nil {
		exists = Exists
	}
	var out []string
	for _, c := range ShellChanges(in.Files, in.Cwd, exists) {
		names := strings.Join(c.Names, ", ")
		args := make([]string, len(c.Names))
		for i, n := range c.Names {
			args[i] = shellword.Quote(n)
		}
		files, dir := strings.Join(args, " "), shellword.Quote(c.Dir)
		out = append(out, fmt.Sprintf("this run changed %s in %s. Your next `nix develop` or `nix-shell` there runs what they say, as you and outside Tego, and chooses which programs the next run's names lead to. Read them first: `git -C %s diff HEAD -- %s` shows what is not committed, `git -C %s log -p -- %s` a commit this run made.",
			names, c.Dir, dir, files, dir, files))
		if c.Envrc {
			out = append(out, fmt.Sprintf("with direnv in %s, your next prompt may already have run them.", c.Dir))
		}
	}
	if len(out) > 0 {
		if in.Files.Truncated {
			out = append(out, fmt.Sprintf("the list of files this run changed stops at %d paths, so there may be more.", checkreceipt.MaxPaths))
		}
		if in.Why != "" {
			out = append(out, fmt.Sprintf("%s, so there may be more.", in.Why))
		}
		return out
	}
	why := in.Why
	if why == "" {
		switch {
		case !in.Files.Recorded:
			why = "its record does not hold the writes a run is allowed"
		case in.Files.Truncated:
			why = fmt.Sprintf("its list of changed files stops at %d paths", checkreceipt.MaxPaths)
		default:
			return nil
		}
	}
	switch in.MayWrite {
	case MayWriteYes:
		return []string{fmt.Sprintf("this run could write the files your dev shell is made from, and its record cannot say whether this run changed them (%s). Read them before you enter the shell again.", why)}
	case MayWriteUnknown:
		if len(shellFoldersAbove(in.Cwd, exists)) > 0 {
			return []string{fmt.Sprintf("this project holds the files a dev shell is made from, and the record of this run cannot say whether this run changed them (%s). Read them before you enter the shell again.", why)}
		}
	}
	return nil
}
