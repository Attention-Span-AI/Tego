// SPDX-License-Identifier: AGPL-3.0-only

package mcptools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// The files in the run directory.
const (
	// FileName is the overlay: <ledger_root>/<run>/mcp-tools.json.
	FileName = "mcp-tools.json"
	// LockName is the writers' lock, flocked for each read-modify-write so the CLI and the dashboard never lose
	// each other's change.
	LockName = "mcp-tools.lock"
)

// lockWait bounds how long a writer waits for another writer's lock.
const lockWait = 3 * time.Second

// ErrUntrusted is a file the relay does not read: not a regular file, reached through a symlink, not owned by this
// process's user (or root), or writable by its group or others.
var ErrUntrusted = errors.New("mcptools: file not trusted")

// Signature is what a poll compares to tell that the overlay changed: a writer replaces the file by a rename, so
// every write is a new inode. The zero value is no file.
type Signature struct {
	Dev, Ino      uint64
	Size          int64
	MtimeNS, CtNS int64
	Exists        bool
	Errored       bool
}

// Stat is the overlay's signature in dir, without opening it. A file that is not there is the zero Signature; one
// that cannot be stat'ed for another reason is Errored.
func Stat(dir string) Signature {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(dir, FileName), &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return Signature{}
		}
		return Signature{Errored: true}
	}
	return Signature{Dev: st.Dev, Ino: st.Ino, Size: st.Size, MtimeNS: st.Mtim.Nano(), CtNS: st.Ctim.Nano(), Exists: true}
}

// Read is the overlay in dir, decoded and validated against run. A file that is not there is os.ErrNotExist (no live
// switches).
func Read(dir, run string) (*Overlay, error) {
	b, err := readTrusted(filepath.Join(dir, FileName), MaxFileBytes)
	if err != nil {
		return nil, err
	}
	return Decode(b, run)
}

// Update is the one read-modify-write of the overlay in dir: under the writers' lock it reads the overlay (a new one
// when there is none), hands it to fn, and, when fn reports a change, writes it by an atomic rename. An overlay that
// is there but unreadable is an error, never replaced: the relay keeps the last good one in force. It returns the
// overlay as it now stands.
func Update(ctx context.Context, dir, run string, fn func(*Overlay) (bool, error)) (*Overlay, error) {
	root, err := openRunDir(dir)
	if err != nil {
		return nil, fmt.Errorf("mcp-tools lock: %w", err)
	}
	defer func() { _ = root.Close() }() // a path descriptor: nothing to flush
	unlock, err := lock(ctx, root, dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	o, err := readIn(root, dir, run)
	switch {
	case errors.Is(err, os.ErrNotExist):
		o = New(run)
	case err != nil:
		return nil, fmt.Errorf("the run's %s cannot be read, so it is not replaced (remove it to start over): %w", FileName, err)
	}
	changed, err := fn(o)
	if err != nil || !changed {
		return o, err
	}
	b, err := o.Encode()
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(root, dir, FileName, b, 0o600); err != nil {
		return nil, err
	}
	return o, nil
}

// SHA256Base is the overlay file's bytes as a preview binds them: the raw bytes, or nil when there is no file.
// A caller hashes them; an unreadable file is an error.
func SHA256Base(dir string) ([]byte, error) {
	b, err := readTrusted(filepath.Join(dir, FileName), MaxFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// readTrusted reads name when it is a regular file reached with no symlink followed, owned by this process's
// effective user or root, not writable by group or others, and at most limit bytes.
func readTrusted(name string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrUntrusted, filepath.Base(name))
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readChecked(f, name, limit)
}

// readIn is Read of the overlay in the folder root holds, dir its path for words: the file is opened beneath root, so
// the text an Update changes is the locked folder's.
func readIn(root *sys.FD, dir, run string) (*Overlay, error) {
	fd, _, err := beneath.Open(context.Background(), root, dir, FileName, beneath.Options{Flags: unix.O_RDONLY})
	switch {
	case errors.Is(err, unix.ELOOP):
		return nil, fmt.Errorf("%w: %s is a symlink", ErrUntrusted, FileName)
	case errors.Is(err, beneath.ErrNotRegular):
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUntrusted, FileName)
	case err != nil:
		return nil, err
	}
	f, err := fd.Release(filepath.Join(dir, FileName))
	if err != nil {
		_ = fd.Close() // Release failed; the owner still holds it
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := readChecked(f, FileName, MaxFileBytes)
	if err != nil {
		return nil, err
	}
	return Decode(b, run)
}

// readChecked reads the open file f, named name for words, as readTrusted says.
func readChecked(f *os.File, name string, limit int64) ([]byte, error) {
	var st unix.Stat_t
	if err := sys.FstatFile(f, &st); err != nil {
		return nil, err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUntrusted, filepath.Base(name))
	case st.Uid != uint32(os.Geteuid()) && st.Uid != 0:
		return nil, fmt.Errorf("%w: %s is owned by uid %d", ErrUntrusted, filepath.Base(name), st.Uid)
	case st.Mode&0o022 != 0:
		return nil, fmt.Errorf("%w: %s is writable by its group or others", ErrUntrusted, filepath.Base(name))
	case st.Size > limit:
		return nil, fmt.Errorf("%w: %s of %d bytes, more than %d", ErrInvalid, filepath.Base(name), st.Size, limit)
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// openRunDir holds the run's folder dir: its links are resolved once and it is opened with no link on its path.
func openRunDir(dir string) (*sys.FD, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	return beneath.Root(resolved)
}

// lock flocks LockName in the folder root holds, dir its path for words, waiting at most lockWait, and returns its
// release.
func lock(ctx context.Context, root *sys.FD, dir string) (func(), error) {
	f, err := openBeneath(ctx, root, dir, LockName, unix.O_RDWR|unix.O_CREAT, 0o600)
	if err != nil {
		return nil, fmt.Errorf("mcp-tools lock: %w", err)
	}
	deadline := time.Now().Add(lockWait)
	for {
		err := sys.Flock(f, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil // closing the file drops the flock
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) || ctx.Err() != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) {
				err = errors.New("another writer holds it")
			}
			return nil, fmt.Errorf("mcp-tools lock: %w", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// writeFile is writeAtomic in the run folder dir, opened here.
func writeFile(dir, name string, b []byte, perm os.FileMode) error {
	root, err := openRunDir(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() // a path descriptor: nothing to flush
	return writeAtomic(root, dir, name, b, perm)
}

// writeAtomic replaces name in the folder root holds, dir its path for words, with b: a new file of mode perm, made
// exclusively beneath root, synced, renamed over it with renameat, and the folder synced.
func writeAtomic(root *sys.FD, dir, name string, b []byte, perm os.FileMode) error {
	tmp, f, err := createTemp(root, dir, "."+name+".", perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = root.Borrow(func(n int) error { return unix.Renameat(n, tmp, n, name) })
	}
	if werr != nil {
		_ = root.Borrow(func(n int) error { return unix.Unlinkat(n, tmp, 0) })
		return werr
	}
	d, err := root.Openat(".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil // the rename is done; only its durability across a crash is not proved
	}
	_ = d.Fsync()
	return d.Close()
}

// createTemp makes a file beneath root named prefix and a random suffix, exclusively, and returns its name and the
// open file.
func createTemp(root *sys.FD, dir, prefix string, perm os.FileMode) (string, *os.File, error) {
	for range 16 {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", nil, err
		}
		name := prefix + hex.EncodeToString(rnd[:])
		f, err := openBeneath(context.Background(), root, dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, uint32(perm.Perm()))
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		return name, f, err
	}
	return "", nil, unix.EEXIST
}

// openBeneath opens name beneath root with flags (beneath.Open: no link followed, a regular file only) as an *os.File.
func openBeneath(ctx context.Context, root *sys.FD, dir, name string, flags int, mode uint32) (*os.File, error) {
	fd, _, err := beneath.Open(ctx, root, dir, name, beneath.Options{Flags: flags, Mode: mode})
	if err != nil {
		return nil, err
	}
	f, err := fd.Release(filepath.Join(dir, name))
	if err != nil {
		_ = fd.Close() // Release failed; the owner still holds it
		return nil, err
	}
	return f, nil
}

// By is the by of a change this process makes, via "cli" or "dashboard": "uid:<uid> pid:<pid> <via>", the form an
// answer line's by has (internal/liveblock.By's form).
func By(via string) string {
	return fmt.Sprintf("uid:%d pid:%d %s", os.Getuid(), os.Getpid(), via)
}
