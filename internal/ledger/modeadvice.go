// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// A run's agent runs as the user who owns the run directory, and at tier 1 nothing stops its chmod (GAPS C52): it can
// take the rights off its own run directory, its events file or its blobs/ while it lives, and every reader of the
// run then answers "permission denied". `tego run` and `tego gc` give the owner those rights back (the runtime's
// restoreRunDirs); a reader that only reads changes no mode, so it says the exact state and the one command instead.

// Euid is the effective uid the run directories' owners are compared with; a variable so a test can be another user.
var Euid = os.Geteuid

// OtherOwnerError is a run directory that belongs to another uid: usually root's, the folder of a root-tier run that is
// going now or whose launcher was lost (a root launcher hands a run directory to the invoking user only when it ends,
// Writer.Close). It is a permission refusal (errors.Is(err, fs.ErrPermission)), and the one thing a reader may not
// do with it: it never trusts or writes a folder that is not its own. A command that lists runs says it as a note
// beside the table instead of failing (AsOtherOwner), and every command that names the run says the same sentence.
type OtherOwnerError struct {
	Dir string // the run directory
	UID int    // the uid that owns it
}

// OtherOwnerWords writes the sentence for a folder of another uid (root's run above all), naming the commands that read it and end it.
// The command line package sets it, since it alone knows how to name this program for sudo; unset, the plain sentence
// below stands.
var OtherOwnerWords func(e *OtherOwnerError) string

func (e *OtherOwnerError) Error() string {
	if OtherOwnerWords != nil {
		return OtherOwnerWords(e)
	}
	return fmt.Sprintf("%s belongs to uid %d, not you: only its owner or root can give it back its rights", e.Dir, e.UID)
}

// Is makes the error a permission refusal, which is what the open under it was.
func (e *OtherOwnerError) Is(target error) bool { return target == fs.ErrPermission }

// AsOtherOwner finds an OtherOwnerError in err.
func AsOtherOwner(err error) (*OtherOwnerError, bool) {
	var o *OtherOwnerError
	if errors.As(err, &o) {
		return o, true
	}
	return nil, false
}

// OtherOwnerOf is the OtherOwnerError for run directory dir when another uid owns it, nil otherwise (or when it cannot
// be looked at).
func OtherOwnerOf(dir string) *OtherOwnerError {
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || int(st.Uid) == Euid() {
		return nil
	}
	return &OtherOwnerError{Dir: dir, UID: int(st.Uid)}
}

// ModeAdvice says what keeps the user out of run directory dir and the one command that gives them back their rights,
// or "" when it finds no such state: a directory it cannot stat, that is not one, whose owner rights and those of
// the three names a run is read through (events.jsonl or a split run's segment files, the lock file, blobs/) are all there, or that it cannot
// explain. The command adds the owner's bits only (chmod u+rwX), never a group or other right, so it widens nothing
// beyond the 0700 and 0600 the run was made with. A directory of another user's is an OtherOwnerError: it says whose it is, the
// command that reads it as root and the one that ends a run whose launcher was lost, and no chmod, which only the owner or root can run.
func ModeAdvice(dir string) string {
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return ""
	}
	if int(st.Uid) != Euid() {
		return (&OtherOwnerError{Dir: dir, UID: int(st.Uid)}).Error()
	}
	var lacking []string
	note := func(p string, mode uint32, need uint32) {
		if mode&need != need {
			lacking = append(lacking, fmt.Sprintf("%s has mode %04o, which lacks your %s", p, mode&0o7777, rightsWord(need)))
		}
	}
	note(dir, st.Mode, 0o700)
	if st.Mode&0o100 != 0 { // the names below can be looked at only through a directory the owner may search
		for _, n := range []struct {
			name string
			need uint32
		}{{EventsFile, 0o600}, {LockFile, 0o600}, {BlobsDir, 0o700}} {
			var cs syscall.Stat_t
			if err := syscall.Lstat(filepath.Join(dir, n.name), &cs); err == nil && cs.Uid == st.Uid {
				note(filepath.Join(dir, n.name), cs.Mode, n.need)
			}
		}
		// A split run's record is its segment files, in place of events.jsonl: the first few that lack the rights.
		if ents, err := os.ReadDir(dir); err == nil {
			shown := 0
			for _, e := range ents {
				if _, ok := ParseSegmentName(e.Name()); !ok || shown == 3 {
					continue
				}
				var cs syscall.Stat_t
				if err := syscall.Lstat(filepath.Join(dir, e.Name()), &cs); err == nil && cs.Uid == st.Uid && cs.Mode&0o600 != 0o600 {
					note(filepath.Join(dir, e.Name()), cs.Mode, 0o600)
					shown++
				}
			}
		}
	}
	if len(lacking) == 0 {
		return ""
	}
	return strings.Join(lacking, "; ") + "; give them back with: chmod -R u+rwX " + shellQuote(dir)
}

func rightsWord(need uint32) string {
	if need == 0o700 {
		return "read, write and search"
	}
	return "read and write"
}

// WithModeAdvice is err with ModeAdvice(dir) after it when err is a permission refusal and the advice has something to say.
func WithModeAdvice(dir string, err error) error {
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		return err
	}
	if o := OtherOwnerOf(dir); o != nil {
		return fmt.Errorf("%w; %w", err, o)
	}
	if a := ModeAdvice(dir); a != "" {
		return fmt.Errorf("%w; %s", err, a)
	}
	return err
}

// shellQuote is s as one word for a POSIX shell: single quotes, each embedded quote as '\”.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
