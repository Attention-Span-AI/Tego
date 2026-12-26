// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// guideParent resolves the machine's directory layout, then pins the folder that holds the file, making it first when create is set.
// Only that folder must belong to the caller; its write permissions do not expose a private file.
func guideParent(home, rel string, create bool) (*os.File, error) {
	if !filepath.IsAbs(home) {
		return nil, errors.New("home must be absolute")
	}
	full := filepath.Join(home, filepath.Dir(rel))
	there, missing, err := guideFolderThere(full)
	if err == nil && missing != "" && !create {
		err = &fs.PathError{Op: "open", Path: full, Err: unix.ENOENT}
	}
	if err != nil {
		return nil, err
	}
	owned, err := openGuideFolder(there, missing)
	if err != nil {
		return nil, err
	}
	dir, err := owned.Release(filepath.Join(there, missing))
	if err != nil {
		_ = owned.Close()
		return nil, err
	}
	err = sys.FileDo(dir, func(fd int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Uid != uint32(os.Geteuid()) {
			return foreignFolderError(home, full)
		}
		return nil
	})
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// guideFolderThere is the last folder on the way to full that is there, with the person's own links on it resolved, and the
// path beneath it of full's folders that are missing, "" when none is.
func guideFolderThere(full string) (there, missing string, err error) {
	for at := full; ; at = filepath.Dir(at) {
		there, err = filepath.EvalSymlinks(at)
		if err == nil || !errors.Is(err, fs.ErrNotExist) || at == "/" {
			return there, missing, err
		}
		missing = filepath.Join(filepath.Base(at), missing)
	}
}

// openGuideFolder makes the folders missing beneath there, both as guideFolderThere read them, and opens the last one. A link that
// came to be on the way since then is refused, so nothing is made or opened where it leads.
func openGuideFolder(there, missing string) (*sys.FD, error) {
	root, err := beneath.Root(there)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() // an O_PATH descriptor: nothing to flush
	if _, err := beneath.MkdirAll(context.Background(), root, there, missing, 0o700); err != nil {
		return nil, err
	}
	held, err := beneath.Walk(root, there, missing)
	if err != nil {
		return nil, err
	}
	defer func() { _ = held.Close() }() // an O_PATH descriptor: nothing to flush
	return held.Openat(".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// foreignFolderError says that the folder full, under home, is not the caller's. When a link on the way (the person's
// own, as on a machine whose home folders are links into a persistent disk) leads to the folder that is someone else's,
// it names the link: it is the part the person can change.
func foreignFolderError(home, full string) error {
	rel, err := filepath.Rel(home, full)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("folder belongs to someone else: %s", full)
	}
	at := home
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		if st, err := os.Lstat(at); err == nil && st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s; the folder it leads to belongs to someone else", identity.LinkRefusedWords(at))
		}
	}
	return fmt.Errorf("folder belongs to someone else: %s", full)
}

// openGuideAt transfers the newly opened descriptor from its owner to the file used for I/O.
func openGuideAt(dir *os.File, name string, flags int, mode uint32) (*os.File, error) {
	var f *os.File
	err := sys.FileDo(dir, func(fd int) error {
		owned, e := sys.Own(unix.Openat(fd, name, flags|unix.O_CLOEXEC, mode))
		if e != nil {
			return e
		}
		f, e = owned.Release(name)
		if e != nil {
			_ = owned.Close()
		}
		return e
	})
	return f, err
}

// errUnsafeGuideFile marks a file the guide will not read or replace: not a regular file, someone else's, a link, or,
// for a secret, open to group or others.
var errUnsafeGuideFile = errors.New("unsafe file")

// Two kinds of errUnsafeGuideFile, for a secret that is the caller's own regular file: errReadableGuideFile when others
// could read it and only the caller change it, and errChangeableGuideFile when others could change it.
var (
	errReadableGuideFile   = fmt.Errorf("%w", errUnsafeGuideFile)
	errChangeableGuideFile = fmt.Errorf("%w", errUnsafeGuideFile)
)

// ownGuideFile refuses a file that is not a regular file of the caller's own.
func ownGuideFile(st *unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: file is not a regular file", errUnsafeGuideFile)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: file belongs to someone else", errUnsafeGuideFile)
	}
	return nil
}

// readGuideFile reads a secret file under home: the caller's own regular file, closed to group and others.
func readGuideFile(home, rel string) ([]byte, error) {
	return readGuideData(home, rel, true)
}

// readGuideData reads a file under home with no size limit; a secret must also be closed to group and others.
func readGuideData(home, rel string, secret bool) ([]byte, error) {
	return readGuideDataMax(home, rel, secret, 0)
}

// readGuideDataMax is readGuideData that refuses a file longer than max bytes (0: no limit), so a file somebody else can
// grow is never read whole into memory.
func readGuideDataMax(home, rel string, secret bool, max int64) ([]byte, error) {
	dir, err := guideParent(home, rel, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	f, err := openGuideAt(dir, filepath.Base(rel), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symbolic link", errUnsafeGuideFile, rel)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	err = sys.FileDo(f, func(fd int) error {
		var st unix.Stat_t
		if e := unix.Fstat(fd, &st); e != nil {
			return e
		}
		if err := ownGuideFile(&st); err != nil {
			return err
		}
		if secret && st.Mode&0022 != 0 {
			return fmt.Errorf("%w: %s can be changed by group or others", errChangeableGuideFile, rel)
		}
		if secret && st.Mode&0044 != 0 {
			return fmt.Errorf("%w: %s is readable by group or others", errReadableGuideFile, rel)
		}
		if max > 0 && st.Size > max {
			return fmt.Errorf("%s is too large (over %d bytes)", rel, max)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if max > 0 {
		b, err := io.ReadAll(io.LimitReader(f, max+1))
		if err == nil && int64(len(b)) > max {
			err = fmt.Errorf("%s is too large (over %d bytes)", rel, max)
		}
		return b, err
	}
	return io.ReadAll(f)
}

// validateGuideDestination accepts a destination that is missing, the caller's own link or the caller's own regular
// file, and refuses anything else, so a rename never replaces another account's file.
func validateGuideDestination(dir *os.File, name string) error {
	return sys.FileDo(dir, func(fd int) error {
		var st unix.Stat_t
		err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK && st.Uid == uint32(os.Geteuid()) {
			return nil
		}
		return ownGuideFile(&st)
	})
}

// replaceGuideFile writes text to rel under home, replacing what is there.
func replaceGuideFile(home, rel string, text []byte, mode os.FileMode) error {
	f, err := publishGuideFile(home, rel, text, mode)
	if err != nil {
		return err
	}
	return f.Close()
}

// publishGuideFile writes text to rel under home as a new file renamed over rel, and returns it open.
func publishGuideFile(home, rel string, text []byte, mode os.FileMode) (*os.File, error) {
	return publishGuideFileVia(home, rel, text, mode, "")
}

// replaceGuideSecret is replaceGuideFile for a file that holds a credential (mode 0600): its temporary copy is made
// where guideStage says.
func replaceGuideSecret(home, rel string, text []byte) error {
	f, err := publishGuideFileVia(home, rel, text, 0o600, guideStage(rel))
	if err != nil {
		return err
	}
	return f.Close()
}

// guideStage is the folder, under home, in which the temporary copy of rel is made before it is renamed into place: ""
// for the folder rel is in, and ~/.tego for a saved sign-in and an agent's own login. Every run read-denies ~/.tego
// (R6a), so a copy there is never a second readable file of a credential; one made beside agent.env would be granted to
// a run that started while a save was in flight (the ruleset grants each name the folder has at that moment), and the
// rename would then hand that run the new file.
func guideStage(rel string) string {
	if rel == agentEnvRel || agentknow.KeptAt(rel) != nil {
		return ".tego"
	}
	return ""
}

// guideCopies begins the name of the copy a file is written to before it is renamed into place.
const guideCopies = ".tego-save-"

// guideRenameat is unix.Renameat, a variable so a test sees which folder the copy is renamed from.
var guideRenameat = func(oldDir *os.File, old string, newDir *os.File, name string) error {
	return sys.FileDo(oldDir, func(from int) error {
		return sys.FileDo(newDir, func(to int) error { return unix.Renameat(from, old, to, name) })
	})
}

// publishGuideFileVia makes rel's temporary copy in the folder stage names under home ("" for rel's own folder) and
// renames it over rel. A stage on another file system (rename says EXDEV) is given up for rel's own folder.
func publishGuideFileVia(home, rel string, text []byte, mode os.FileMode, stage string) (*os.File, error) {
	dir, err := guideParent(home, rel, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	name := filepath.Base(rel)
	if err := validateGuideDestination(dir, name); err != nil {
		return nil, err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	tmp := guideCopies + hex.EncodeToString(random[:])
	from := dir
	if stage != "" {
		sd, err := guideParent(home, filepath.Join(stage, name), true)
		if err != nil {
			return nil, err
		}
		defer func() { _ = sd.Close() }()
		from = sd
	}
	f, err := openGuideAt(from, tmp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, err
	}
	published := false
	defer func() {
		if !published {
			_ = f.Close()
		}
	}()
	removeTmp := func(d *os.File) { _ = sys.FileDo(d, func(fd int) error { return unix.Unlinkat(fd, tmp, 0) }) }
	err = f.Chmod(mode)
	if err == nil {
		_, err = f.Write(text)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		removeTmp(from)
		return nil, err
	}
	if err := validateGuideDestination(dir, name); err != nil {
		removeTmp(from)
		return nil, err
	}
	if err := guideRenameat(from, tmp, dir, name); err != nil {
		removeTmp(from)
		if from != dir && errors.Is(err, unix.EXDEV) {
			_ = f.Close()
			published = true // closed here; the retry makes its own file
			return publishGuideFileVia(home, rel, text, mode, "")
		}
		return nil, err
	}
	published = true
	return f, nil
}
