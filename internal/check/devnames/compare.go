// SPDX-License-Identifier: AGPL-3.0-only

package devnames

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The kinds of a Change.
const (
	// ChangeMoved is a name the last run bound in a store folder that this run binds, in a store folder, to another file.
	ChangeMoved ChangeKind = iota
	// ChangeChosen is a name the last run found outside the dev shell's folders that a store folder now supplies.
	ChangeChosen
	// ChangeInYourFolder is a name the last run found in a dev shell's folder, or in a folder that is not yours, that is now
	// found in a folder of the person's own.
	ChangeInYourFolder
)

// ChangeKind says which move a Change is.
type ChangeKind int

// Where a name was found in the last run, as Change.Was says it.
const wasStore = "store"

// Change is one name whose file in this run is not the file the last run bound it to, or whose place of finding moved.
type Change struct {
	Kind ChangeKind
	Name string
	Old  string
	New  string
	// Was is where the last run found the name of a ChangeChosen or ChangeInYourFolder: a record.ExecClass* value for a
	// name found outside the dev shell's folders, or "store" for one found in them.
	Was string
	// OldGone is true when the last run's file is no longer there: Tego cannot say whether the name changed, and never
	// searches on for a later folder's file to call it the same.
	OldGone bool
	// NewKind says what the new file is, in a few words (Kind).
	NewKind string
}

// Compare lists, in name order, the names the last run bound in a store folder (old) that this run's compile also found in
// a store folder named on its PATH (now) and bound to a different file. A name the contract no longer lists, or that is
// now found anywhere else (a profile, the project), is not compared: the words say so. exists answers whether a file
// is still there, kind what the new file is.
func Compare(old []record.ExecBound, now []agent.BoundName, exists func(string) bool, kind func(string) string) []Change {
	var out []Change
	for _, o := range old {
		i := slices.IndexFunc(now, func(b agent.BoundName) bool { return b.Name == o.Name })
		if i < 0 || now[i].File == o.File {
			continue
		}
		out = append(out, Change{Name: o.Name, Old: o.File, New: now[i].File, OldGone: !exists(o.File), NewKind: kind(now[i].File)})
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// CompareWhere lists, in name order, the names whose place of finding moved between the last run and this one without both
// being a store file: a name now in a store folder that the last run found outside them (ChangeChosen), and a name now found
// in a folder of the person's own (class yours) that the last run found in a dev shell's folder or in a place that was not
// the person's (ChangeInYourFolder). prev.Bound and prev.Elsewhere say where the last run found each name; a name in
// neither was not in the last run's contract, and a ledger without prev.Elsewhere says nothing about the names outside the
// store, so neither is listed. A name the person's folders held in both runs is not compared: the file may have changed.
// kind says what a new store file is; a file in the person's own folders is never read.
func CompareWhere(prev Previous, store []agent.BoundName, elsewhere []agent.ClassedName, kind func(string) string) []Change {
	var out []Change
	for _, o := range prev.Elsewhere {
		if i := slices.IndexFunc(store, func(b agent.BoundName) bool { return b.Name == o.Name }); i >= 0 {
			out = append(out, Change{Kind: ChangeChosen, Name: o.Name, New: store[i].File, NewKind: kind(store[i].File), Was: o.Class})
		}
	}
	for _, e := range elsewhere {
		if e.Class != record.ExecClassYours {
			continue
		}
		if i := slices.IndexFunc(prev.Bound, func(b record.ExecBound) bool { return b.Name == e.Name }); i >= 0 {
			out = append(out, Change{Kind: ChangeInYourFolder, Name: e.Name, New: e.File, Was: wasStore})
		} else if i := slices.IndexFunc(prev.Elsewhere, func(b record.ExecElsewhere) bool { return b.Name == e.Name }); i >= 0 && prev.Elsewhere[i].Class != record.ExecClassYours {
			out = append(out, Change{Kind: ChangeInYourFolder, Name: e.Name, New: e.File, Was: prev.Elsewhere[i].Class})
		}
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Changes is every Change between the last run and this one, in name order: Compare's and CompareWhere's.
func Changes(prev Previous, store []agent.BoundName, elsewhere []agent.ClassedName, exists func(string) bool, kind func(string) string) []Change {
	out := append(Compare(prev.Bound, store, exists, kind), CompareWhere(prev, store, elsewhere, kind)...)
	slices.SortStableFunc(out, func(a, b Change) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Exists reports whether name is still on disk. Only a missing file (or a missing folder on the way) is gone: a file this
// process may not stat is not said to be.
func Exists(name string) bool {
	_, err := os.Lstat(name)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

// shells are the interpreters a script's first line names that the words call a shell script.
var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "fish": true}

// unreadable is Kind's answer for a file it did not read.
const unreadable = "a file Tego could not read"

// Kind says what a store file is from its first bytes: a compiled program, a shell script, a script some other program runs, or a
// file of another kind. Nothing is executed. The file is read only when, with every link on its way resolved, it is a regular
// file under /nix/store: a name in a store folder may be a link to anywhere, and the start reads it as the launcher (root at
// the higher levels), so a link that leaves the store, a FIFO and a device are not opened at all.
func Kind(file string) string { return kindUnder(storeRoot, file) }

// storeRoot is the Nix store's folder.
const storeRoot = "/nix/store"

// kindUnder is Kind for a store at root.
func kindUnder(root, file string) string {
	store, err := filepath.EvalSymlinks(root)
	if err != nil {
		return unreadable
	}
	real, err := filepath.EvalSymlinks(file)
	if err != nil || !strings.HasPrefix(real, strings.TrimSuffix(store, "/")+"/") {
		return unreadable
	}
	fd, err := sys.Own(unix.Open(real, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0))
	if err != nil {
		return unreadable
	}
	defer func() { _ = fd.Close() }() // a no-op once Release has handed the number on
	var st unix.Stat_t
	if fd.Fstat(&st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return unreadable
	}
	f, err := fd.Release(real)
	if err != nil {
		return unreadable
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 256)
	n, _ := io.ReadFull(f, head)
	return kindOf(head[:n])
}

func kindOf(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte("\x7fELF")):
		return "a compiled program"
	case bytes.HasPrefix(head, []byte("#!")):
		line, _, _ := bytes.Cut(head[2:], []byte("\n"))
		words := strings.Fields(string(line))
		if len(words) == 0 {
			return "a script"
		}
		prog := filepath.Base(words[0])
		if prog == "env" && len(words) > 1 {
			prog = filepath.Base(words[len(words)-1])
		}
		if shells[prog] {
			return "a shell script"
		}
		return "a script run by " + printable(prog)
	}
	return "a file that is neither a program nor a script"
}

// printable drops what is not plain text from a word read out of a file.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
