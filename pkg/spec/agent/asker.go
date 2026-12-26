// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Asker says for which contract a profile is asked.
type Asker struct {
	// File is the absolute path of the contract file being loaded, every link followed: the file that was opened, never
	// the spelling a caller gave. Two links to one file are one File, and a copy is another. It is "" for a contract
	// that is no file, such as standard input, and for one whose place could not be found out.
	File string
	// Chain is the profiles between that file and the extends: that names the profile, the contract's own first. It is
	// empty for a name the contract itself writes.
	Chain []string
}

// AskedProfileSource is optional on a ProfileSource: one that serves a name to some contracts only. The loader asks it
// through ResolveFor and never through Resolve.
type AskedProfileSource interface {
	// ResolveFor is Resolve told who asks. max is the most bytes to return, -1 for no bound but MaxContractSize.
	ResolveFor(ctx context.Context, who Asker, name string, max int64) (path string, data []byte, err error)
}

// RefusedProfile is the error of a source that holds a name and does not serve it to this contract: what it says in
// place of "not found".
type RefusedProfile struct{ Why, Fix string }

func (e *RefusedProfile) Error() string { return e.Why + "; " + e.Fix }

// asksWho reports whether src holds a source that is told who asks. Without one the loader finds no file's place out.
func asksWho(src ProfileSource) bool {
	if c, ok := src.(*ProfileChain); ok {
		for _, s := range c.dir {
			if _, ok := s.(AskedProfileSource); ok {
				return true
			}
		}
		return false
	}
	_, ok := src.(AskedProfileSource)
	return ok
}

// openedAt is the place of the open file f, which path led to; "" when none can be shown to be f's. The descriptor's
// own link names it, so a path that leads elsewhere by now is not asked.
func openedAt(f *os.File, path string) string {
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		return ""
	}
	at := ""
	if raw, err := f.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) { at, _ = os.Readlink(procSelfFD + strconv.Itoa(int(fd))) }) // "" asks the path below
	}
	if !filepath.IsAbs(at) {
		at = placeOf(path)
	}
	// The link of a file that was renamed over or removed names no file, or another one.
	there, err := os.Lstat(at)
	if err != nil || !os.SameFile(opened, there) {
		return ""
	}
	return at
}

// placeOf is the file path leads to, every link followed; "" when it leads to none. A label such as "<stdin>" is no
// path, whatever file has that name.
func placeOf(path string) string {
	if strings.HasPrefix(path, "<") {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	at, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return ""
	}
	return at
}

// serve asks s for name: through ResolveFor when it wants to know who asks, within max bytes when it can bound its read.
func serve(ctx context.Context, s ProfileSource, who Asker, name string, max int64) (string, []byte, error) {
	if asked, ok := s.(AskedProfileSource); ok {
		return asked.ResolveFor(ctx, who, name, max)
	}
	if bounded, ok := s.(BoundedProfileSource); ok && max >= 0 {
		return bounded.ResolveBounded(ctx, name, max)
	}
	return s.Resolve(name)
}
