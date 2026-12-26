// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ClassedName is a bare exec.allow name the run bound outside a dev shell's store folders, the file it was bound to and the
// class of the place that file lies in (record.ExecClassSystem, ExecClassYours or ExecClassOther).
type ClassedName struct {
	Name  string
	File  string
	Class string
}

// ElsewhereBindings are the BareBindings that StoreBindings does not list, sorted by name, each with the class classOf gives
// its file (FileClass for the invoking user, config.InvokingUID). A name found in a store folder is not listed here, so the
// two lists never share a name.
func (rt *RuleTable) ElsewhereBindings(classOf func(file string) string) []ClassedName {
	inStore := rt.StoreBindings()
	var out []ClassedName
	for _, b := range rt.BareBindings() {
		if slices.ContainsFunc(inStore, func(s BoundName) bool { return s.Name == b.Name }) {
			continue
		}
		out = append(out, ClassedName{Name: b.Name, File: b.File, Class: classOf(b.File)})
	}
	return out
}

// NixStorePresent reports whether this machine has a /nix/store, the machines on which a run's start record names the
// places its other program names were found in (ADR 0174 D20). A variable so a test can describe a machine with or without one.
var NixStorePresent = func() bool {
	fi, err := os.Stat(NixStore)
	return err == nil && fi.IsDir()
}

// classLstat and classReadlink are how FileClass reads the way to a file; variables so a test can describe owners it cannot make.
var (
	classLstat    = os.Lstat
	classReadlink = os.Readlink
)

// FileClass says what kind of place file lies in, for the user uid: record.ExecClassSystem when every directory and link on
// the way (each link followed) is owned by root and no group or other may write it (a sticky directory excepted, as in
// D3's condition 1); record.ExecClassYours when the first place on the way that is not so is owned by uid; and
// record.ExecClassOther when it is owned by another user, or the way cannot be examined, is relative or loops. It reads
// only the way to the file, never its content.
func FileClass(file string, uid int) string {
	if !path.IsAbs(file) {
		return record.ExecClassOther
	}
	cur := filepath.Clean(file)
	for hops := 0; hops < 8; hops++ {
		resolved, relink := "/", ""
		for _, comp := range strings.Split(strings.TrimPrefix(cur, "/"), "/") {
			if comp == "" {
				continue
			}
			next := filepath.Join(resolved, comp)
			fi, err := classLstat(next)
			if err != nil {
				return record.ExecClassOther
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return record.ExecClassOther
			}
			// A link's own mode is always 0777 and says nothing: only its owner counts.
			sticky, link := fi.Mode()&os.ModeSticky != 0, fi.Mode()&os.ModeSymlink != 0
			if st.Uid != 0 || (fi.Mode().Perm()&0o022 != 0 && !sticky && !link) {
				if int(st.Uid) == uid && uid != 0 {
					return record.ExecClassYours
				}
				return record.ExecClassOther
			}
			if link {
				to, err := classReadlink(next)
				if err != nil {
					return record.ExecClassOther
				}
				if !path.IsAbs(to) {
					to = filepath.Join(resolved, to)
				}
				relink = filepath.Join(to, strings.TrimPrefix(cur, next))
				break
			}
			resolved = next
		}
		if relink == "" {
			return record.ExecClassSystem
		}
		cur = relink
	}
	return record.ExecClassOther
}

// InvokerFileClass is FileClass for the user who started the run (config.InvokingUID: the user sudo was called by).
func InvokerFileClass(file string) string {
	uid, _ := config.InvokingUID()
	return FileClass(file, uid)
}
