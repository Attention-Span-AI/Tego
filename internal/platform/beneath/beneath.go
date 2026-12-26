// SPDX-License-Identifier: AGPL-3.0-only

package beneath

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// ErrNotRegular is a final component that is there and is not a regular file: a FIFO, a device, a socket, a folder.
var ErrNotRegular = errors.New("not a regular file")

// ErrLinked is a file to be written that has another name: that name may be outside the root, so a write through
// this one could change a file outside it.
var ErrLinked = errors.New("has another name (a hard link), so a write to it could change a file outside the folder")

// ErrChanged is a file that was replaced at its name between the look that found it a regular file and the open.
var ErrChanged = errors.New("was replaced while it was being opened")

// ErrMoved is a folder on the way that is no longer where the walk found it once the call made or opened its object:
// it was moved, out of the root perhaps, while the walk held it. What the call made at the final step was removed.
var ErrMoved = errors.New("a folder on the way was moved while it was being reached, so nothing was made there")

// Error is a refusal or a failure at one component beneath the root.
type Error struct {
	Op   string // "open", "mkdir" or "create"
	Path string // the component: the root's path, as the caller named it, joined with rel up to the component
	Want string // what the component had to be: "folder" or "file"
	Err  error  // the errno, or one of this package's errors
}

func (e *Error) Unwrap() error { return e.Err }

func (e *Error) Error() string {
	var nr notRegularError
	switch {
	case errors.Is(e.Err, unix.ELOOP):
		return fmt.Sprintf("%s is a symbolic link where a %s was expected", e.Path, e.Want)
	case errors.Is(e.Err, unix.ENOTDIR):
		return fmt.Sprintf("%s is not a folder", e.Path)
	case errors.Is(e.Err, unix.EXDEV):
		return fmt.Sprintf("%s is not a path beneath the folder: it is absolute or holds \"..\"", e.Path)
	case errors.As(e.Err, &nr):
		return fmt.Sprintf("%s is a %s, not a regular file", e.Path, nr.kind)
	case errors.Is(e.Err, ErrLinked), errors.Is(e.Err, ErrChanged), errors.Is(e.Err, ErrMoved):
		return fmt.Sprintf("%s: %v", e.Path, e.Err)
	}
	return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
}

// notRegularError is ErrNotRegular with what is there instead.
type notRegularError struct{ kind string }

func (e notRegularError) Error() string        { return e.kind + " is not a regular file" }
func (e notRegularError) Is(target error) bool { return target == ErrNotRegular }

// openat2 is each step's first call; this package's tests answer it with ENOSYS or EPERM, as a kernel before 5.6 or a
// seccomp filter does, to drive the fallback.
var openat2 = func(dir *sys.FD, name string, how *unix.OpenHow) (*sys.FD, error) { return dir.Openat2(name, how) }

// afterStep, set by this package's tests, runs after each folder on the way is opened, and after Open's look at a
// file that is there, with the path beneath the root, so a test swaps the next component, or the file, there with no
// clock involved.
var afterStep func(rel string)

// retries bounds the restarts of an open the kernel answered EINTR or EAGAIN (openat2 answers EAGAIN when a rename
// raced a lookup it could not prove stayed beneath), and Open's looks again at a name that changed under it.
const retries = 8

// beneathNoLinks is every step's resolution: nothing outside the folder the step starts from, and no symbolic link at
// all, the last component's included. RESOLVE_NO_SYMLINKS implies RESOLVE_NO_MAGICLINKS (a /proc descriptor link);
// it is named for the reader.
const beneathNoLinks = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// folderFlags open a folder on the way: O_PATH, since only *at calls use it (so it needs search permission alone, as
// mkdir does), and O_DIRECTORY. No O_NOFOLLOW: with O_PATH it would open a final link itself, where
// RESOLVE_NO_SYMLINKS refuses it ELOOP.
const folderFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC

// lookFlags look at a final file without opening it for reading or writing: a FIFO does not block, a device is not
// touched.
const lookFlags = unix.O_PATH | unix.O_CLOEXEC

// allowedFlags are the open(2) flags Options.Flags may hold.
const allowedFlags = unix.O_ACCMODE | unix.O_APPEND | unix.O_TRUNC | unix.O_CREAT | unix.O_EXCL | unix.O_NONBLOCK |
	unix.O_CLOEXEC

// Root opens the folder at the absolute path p, with no symbolic link anywhere on it, O_PATH: the root the other
// calls work beneath, the caller's to close. p is the path as the caller checked it, its links resolved then; a link
// on it now means it changed since, and the error names that link. It is one openat2 from "/" with RESOLVE_BENEATH|
// RESOLVE_NO_SYMLINKS, or, where that fails (refused, or to find the component a refusal stops at), a walk from "/"
// a component at a time.
func Root(p string) (*sys.FD, error) {
	if !filepath.IsAbs(p) {
		return nil, &Error{Op: "open", Path: p, Want: "folder", Err: unix.EINVAL}
	}
	p = filepath.Clean(p)
	top, err := sys.Own(unix.Open("/", folderFlags, 0))
	if err != nil {
		return nil, &Error{Op: "open", Path: "/", Want: "folder", Err: err}
	}
	defer func() { _ = top.Close() }() // an O_PATH descriptor: nothing to flush
	rel := strings.TrimPrefix(p, "/")
	if rel == "" {
		return top.Dup()
	}
	for try := 0; ; try++ {
		d, err := openat2(top, rel, &unix.OpenHow{Flags: folderFlags, Resolve: beneathNoLinks})
		if err == nil {
			return d, nil
		}
		if try < retries && (errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN)) {
			continue
		}
		break
	}
	d, _, err := walk(context.Background(), top, "/", strings.Split(rel, "/"), false, 0, false)
	return d, err
}

// Walk opens the existing folder rel beneath root, O_PATH, a component at a time, with no link followed and nothing
// made; "" or "." is the root's own duplicate. The descriptor is the caller's to close. name is the root's path, for
// errors.
func Walk(root *sys.FD, name, rel string) (*sys.FD, error) {
	names, err := split(rel)
	if err != nil {
		return nil, &Error{Op: "open", Path: rel, Want: "folder", Err: err}
	}
	d, _, err := walk(context.Background(), root, name, names, false, 0, true)
	return d, err
}

// WalkConfirmed is Walk with the move check MkdirAll and Open make after their last step: once the folder is held, it is
// looked up again from root, and when it is no longer the folder at that path (a folder on the way was moved while the
// walk held it) the call fails with ErrMoved. It is a check of one moment, as the package doc says. ctx is checked
// between the walk and the check.
func WalkConfirmed(ctx context.Context, root *sys.FD, name, rel string) (*sys.FD, error) {
	names, err := split(rel)
	if err != nil {
		return nil, &Error{Op: "open", Path: rel, Want: "folder", Err: err}
	}
	d, _, err := walk(ctx, root, name, names, false, 0, true)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = d.Close() // an O_PATH descriptor: nothing to flush
		return nil, err
	}
	if err := confirm(root, d, names); err != nil {
		_ = d.Close() // an O_PATH descriptor: nothing to flush
		return nil, wrap("open", name, rel, "folder", err)
	}
	return d, nil
}

// MkdirAll makes the folder rel beneath root, and every missing folder above it, with mode (as mkdir(2) applies it:
// the umask removes bits), a component at a time; a folder that is there is used. It returns the folders it made, as
// paths beneath root, parent first, those made before a failure included. ctx is checked before each mkdir; one
// already submitted can still finish. name is the root's path, for errors.
func MkdirAll(ctx context.Context, root *sys.FD, name, rel string, mode uint32) ([]string, error) {
	names, err := split(rel)
	if err != nil {
		return nil, &Error{Op: "mkdir", Path: rel, Want: "folder", Err: err}
	}
	if len(names) == 0 {
		return nil, nil
	}
	dirs, last := names[:len(names)-1], names[len(names)-1]
	parent, made, err := walk(ctx, root, name, dirs, true, mode, true)
	if err != nil {
		return made, err
	}
	defer func() { _ = parent.Close() }() // an O_PATH descriptor: nothing to flush
	d, madeLast, err := folderStep(ctx, parent, last, true, mode)
	if madeLast {
		made = append(made, rel)
	}
	if err != nil {
		return made, wrap("mkdir", name, rel, "folder", err)
	}
	_ = d.Close() // an O_PATH descriptor: nothing to flush
	if err := confirm(root, parent, dirs); err != nil {
		if madeLast {
			// AT_REMOVEDIR removes an empty folder alone, never a file, and follows no link.
			_ = parent.Borrow(func(n int) error { return unix.Unlinkat(n, last, unix.AT_REMOVEDIR) }) // best effort
			made = made[:len(made)-1]
		}
		return made, wrap("mkdir", name, rel, "folder", err)
	}
	return made, nil
}

// Options says how Open opens the file.
type Options struct {
	// Flags are open(2)'s: an access mode with any of O_APPEND, O_TRUNC, O_CREAT, O_EXCL and O_NONBLOCK; O_CLOEXEC is
	// added, any other flag is refused (EINVAL). O_CREAT|O_EXCL creates the file and refuses anything at the name
	// (EEXIST); O_CREAT alone opens the regular file at the name, or creates one where nothing is; without O_CREAT
	// only a regular file that is there is opened.
	Flags int
	// Mode is a created file's mode, as open(2) applies it (the umask removes bits).
	Mode uint32
	// DirMode, when not 0, makes a missing folder on the way with this mode, as MkdirAll does; 0 leaves it ENOENT.
	DirMode uint32
}

// Open opens the file rel beneath root as o says and returns its descriptor, the caller's to close, with the folders
// it made on the way (o.DirMode), as MkdirAll returns them. It never follows a link: on the way, a link is refused
// (ELOOP); at the name, a link is EEXIST to an exclusive create, as anything there is, and ELOOP to an open of a file
// that is there. A file that is there is opened for real only when an O_PATH look at it says it is a regular file
// (else ErrNotRegular: a FIFO is never opened, a device never touched) with one name when it is to be written (else
// ErrLinked), and only when the open reaches that same file (else ErrChanged); O_TRUNC empties it only after the
// folder check found its folder beneath the root (a check of one moment: a folder moved out after it carries the file,
// see the package doc). name is the root's path, for errors.
func Open(ctx context.Context, root *sys.FD, name, rel string, o Options) (*sys.FD, []string, error) {
	op := "open"
	if o.Flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT|unix.O_EXCL {
		op = "create"
	}
	if o.Flags&^allowedFlags != 0 || (o.Flags&unix.O_EXCL != 0 && o.Flags&unix.O_CREAT == 0) ||
		(o.Flags&unix.O_TRUNC != 0 && o.Flags&unix.O_ACCMODE == unix.O_RDONLY) {
		return nil, nil, &Error{Op: op, Path: join(name, rel), Want: "file", Err: unix.EINVAL}
	}
	names, err := split(rel)
	if err == nil && len(names) == 0 {
		err = unix.EINVAL // rel names the root, not a file in it
	}
	if err != nil {
		return nil, nil, &Error{Op: op, Path: rel, Want: "file", Err: err}
	}
	dirs, last := names[:len(names)-1], names[len(names)-1]
	parent, made, err := walk(ctx, root, name, dirs, o.DirMode != 0, o.DirMode, true)
	if err != nil {
		return nil, made, err
	}
	defer func() { _ = parent.Close() }() // an O_PATH descriptor: nothing to flush
	if err := ctx.Err(); err != nil {
		return nil, made, err
	}
	f, created, err := fileStep(parent, last, o, func() {
		if afterStep != nil {
			afterStep(rel)
		}
	})
	if err != nil {
		return nil, made, wrap(op, name, rel, "file", err)
	}
	if err := confirm(root, parent, dirs); err != nil {
		if created {
			removeCreated(parent, last, f)
		}
		_ = f.Close() // nothing was written through it
		return nil, made, wrap(op, name, rel, "file", err)
	}
	// O_TRUNC empties a file that was there only now, after confirm found its folder beneath the root: a file moved out
	// with its folder before that check keeps its bytes. One moved out after it is emptied where it went, by a mover who
	// could write it there anyway.
	if !created && o.Flags&unix.O_TRUNC != 0 {
		if err := f.Borrow(func(n int) error { return unix.Ftruncate(n, 0) }); err != nil {
			_ = f.Close() // the truncate's error is the one to report
			return nil, made, wrap(op, name, rel, "file", err)
		}
	}
	return f, made, nil
}

// split is rel's names. rel is relative and clean: absolute, or holding "..", it is refused EXDEV, as RESOLVE_BENEATH
// refuses it, before anything is opened; not clean ("a//b", "a/./b", "a/"), EINVAL. "" and "." are the root itself.
func split(rel string) ([]string, error) {
	if rel == "" || rel == "." {
		return nil, nil
	}
	names := strings.Split(rel, "/")
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") || rel == ".." || strings.Contains(rel, "/../") ||
		strings.HasSuffix(rel, "/..") {
		return nil, unix.EXDEV
	}
	for _, n := range names {
		if n == "" || n == "." {
			return nil, unix.EINVAL
		}
	}
	return names, nil
}

// join is the path of rel beneath the root named name, for errors.
func join(name, rel string) string {
	if name == "" {
		return rel
	}
	return filepath.Join(name, rel)
}

// wrap is err as an *Error at rel, unless it is one already (given its path here when it has none) or the context's.
func wrap(op, name, rel, want string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var e *Error
	if errors.As(err, &e) {
		if e.Path == "" {
			e.Path, e.Want = join(name, rel), want
		}
		return err
	}
	return &Error{Op: op, Path: join(name, rel), Want: want, Err: err}
}

// walk opens the folders names beneath root, one step each, and, with mk set, makes a missing one with mode first. It
// returns the last folder (root's duplicate when names is empty), the caller's to close, and the folders it made, as
// paths beneath root, parent first. name is the root's path, for errors; hook says whether afterStep runs.
func walk(ctx context.Context, root *sys.FD, name string, names []string, mk bool, mode uint32, hook bool) (*sys.FD, []string, error) {
	cur, err := root.Dup()
	if err != nil {
		return nil, nil, err
	}
	var made []string
	for i, n := range names {
		rel := strings.Join(names[:i+1], "/")
		next, madeIt, err := folderStep(ctx, cur, n, mk, mode)
		if madeIt {
			made = append(made, rel)
		}
		_ = cur.Close() // an O_PATH descriptor: nothing to flush
		if err != nil {
			return nil, made, wrap("open", name, rel, "folder", err)
		}
		cur = next
		if hook && afterStep != nil {
			afterStep(rel)
		}
	}
	return cur, made, nil
}

// folderStep opens the folder n in dir and, with mk set, makes it first with mode when it is missing; madeIt says
// this call made it. EEXIST from the mkdir means something came to be there since the open, and the open after it
// says what.
func folderStep(ctx context.Context, dir *sys.FD, n string, mk bool, mode uint32) (next *sys.FD, madeIt bool, err error) {
	next, err = step(dir, n, folderFlags, 0)
	if !errors.Is(err, unix.ENOENT) || !mk {
		return next, false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	err = dir.Borrow(func(fd int) error { return unix.Mkdirat(fd, n, mode) })
	switch {
	case err == nil:
		madeIt = true
	case !errors.Is(err, unix.EEXIST):
		return nil, false, &Error{Op: "mkdir", Err: err} // the caller names the path
	}
	next, err = step(dir, n, folderFlags, 0)
	return next, madeIt, err
}

// fileStep opens last in parent as o says, O_TRUNC aside (Open empties the file after its folder check); created says
// this call made the file. looked runs after a look found something at the name, before the open (afterStep's place
// for a file that is there).
func fileStep(parent *sys.FD, last string, o Options, looked func()) (f *sys.FD, created bool, err error) {
	access := o.Flags&^(unix.O_CREAT|unix.O_EXCL|unix.O_TRUNC) | unix.O_CLOEXEC
	create := func() (*sys.FD, bool, error) {
		f, err := step(parent, last, access|unix.O_CREAT|unix.O_EXCL, o.Mode)
		return f, err == nil, err
	}
	if o.Flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT|unix.O_EXCL {
		return create()
	}
	for range retries {
		look, err := step(parent, last, lookFlags, 0)
		if errors.Is(err, unix.ENOENT) && o.Flags&unix.O_CREAT != 0 {
			f, created, err := create()
			if errors.Is(err, unix.EEXIST) {
				continue // something came to be at the name since the look: look again
			}
			return f, created, err
		}
		if err != nil {
			return nil, false, err
		}
		looked()
		f, err := reopen(parent, last, look, access, writes(o.Flags))
		_ = look.Close() // an O_PATH descriptor: nothing to flush
		return f, false, err
	}
	return nil, false, unix.EEXIST
}

// writes reports whether flags open a file for writing.
func writes(flags int) bool {
	return flags&unix.O_ACCMODE != unix.O_RDONLY || flags&(unix.O_TRUNC|unix.O_APPEND) != 0
}

// reopen opens last in parent for real once look, an O_PATH descriptor of it, says it may be (regular), and returns
// it only when the open reached that same file. O_NONBLOCK is on for the open, so a FIFO swapped in meanwhile does
// not block it, and taken off after unless access asked for it.
func reopen(parent *sys.FD, last string, look *sys.FD, access int, writing bool) (*sys.FD, error) {
	var was unix.Stat_t
	if err := look.Fstat(&was); err != nil {
		return nil, err
	}
	if err := regular(&was, writing); err != nil {
		return nil, err
	}
	f, err := step(parent, last, access|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var is unix.Stat_t
	err = f.Fstat(&is)
	if err == nil && (is.Dev != was.Dev || is.Ino != was.Ino) {
		err = ErrChanged
	}
	if err == nil {
		err = regular(&is, writing)
	}
	if err == nil && access&unix.O_NONBLOCK == 0 {
		err = f.Borrow(func(n int) error {
			fl, err := unix.FcntlInt(uintptr(n), unix.F_GETFL, 0)
			if err == nil {
				_, err = unix.FcntlInt(uintptr(n), unix.F_SETFL, fl&^unix.O_NONBLOCK)
			}
			return err
		})
	}
	if err != nil {
		_ = f.Close() // nothing was written through it
		return nil, err
	}
	return f, nil
}

// regular is nil for a regular file, with one name when it is to be written; else why it is not opened.
func regular(st *unix.Stat_t, writing bool) error {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		return unix.ELOOP
	case unix.S_IFDIR:
		return notRegularError{"folder"}
	case unix.S_IFIFO:
		return notRegularError{"named pipe"}
	case unix.S_IFSOCK:
		return notRegularError{"socket"}
	case unix.S_IFCHR, unix.S_IFBLK:
		return notRegularError{"device"}
	default:
		return notRegularError{"special file"}
	}
	if writing && st.Nlink > 1 {
		return ErrLinked
	}
	return nil
}

// confirm is nil when held, the folder dirs led to, is still the folder dirs name beneath root, looked up again from
// root with nothing made; else ErrMoved. It is a check of one moment: it says where held was when it looked, not that
// it stays there. A direct child of the root needs no look: held is the root's own duplicate.
func confirm(root, held *sys.FD, dirs []string) error {
	if len(dirs) == 0 {
		return nil
	}
	again, _, err := walk(context.Background(), root, "", dirs, false, 0, false)
	if err != nil {
		return ErrMoved
	}
	defer func() { _ = again.Close() }() // an O_PATH descriptor: nothing to flush
	var a, b unix.Stat_t
	if err := again.Fstat(&a); err != nil {
		return err
	}
	if err := held.Fstat(&b); err != nil {
		return err
	}
	if a.Dev != b.Dev || a.Ino != b.Ino {
		return ErrMoved
	}
	return nil
}

// removeCreated removes the file this call created at last in parent, after a failed confirm: by its name, and only
// while the name still holds that file.
func removeCreated(parent *sys.FD, last string, f *sys.FD) {
	var made, now unix.Stat_t
	if f.Fstat(&made) != nil || parent.Fstatat(last, &now, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		made.Dev != now.Dev || made.Ino != now.Ino {
		return
	}
	_ = parent.Borrow(func(n int) error { return unix.Unlinkat(n, last, 0) }) // best effort: what stays, stays
}

// step opens name in dir with flags (O_CLOEXEC among them) and, with O_CREAT, mode: openat2 with beneathNoLinks, or,
// where that is refused, openat O_NOFOLLOW with the same answers (noFollow).
func step(dir *sys.FD, name string, flags int, mode uint32) (*sys.FD, error) {
	how := &unix.OpenHow{Flags: uint64(flags), Resolve: beneathNoLinks}
	if flags&unix.O_CREAT != 0 {
		how.Mode = uint64(mode) // openat2 refuses a mode without O_CREAT (EINVAL)
	}
	for try := 0; ; try++ {
		fd, err := openat2(dir, name, how)
		if refused(err) {
			fd, err = noFollow(dir, name, flags, mode)
		}
		if try < retries && (errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN)) {
			continue
		}
		return fd, err
	}
}

// refused reports whether err says openat2 is not answered here: ENOSYS from a kernel before 5.6 or from a seccomp
// filter (tego's own run filter answers it so at every tier); EPERM from a container profile that predates it. An
// EPERM the file itself causes (an immutable file opened for writing) comes back from the fallback the same.
func refused(err error) bool { return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) }

// noFollow is step where openat2 is refused. name is one component, so openat with O_NOFOLLOW resolves nothing but
// name in dir: a name that is ".." or holds a "/" could reach past dir, and is refused EXDEV, as RESOLVE_BENEATH
// refuses it. A link at name answers ELOOP, as RESOLVE_NO_SYMLINKS does: a plain open gets ELOOP from O_NOFOLLOW
// itself; with O_DIRECTORY a link answers ENOTDIR as a file does, so fstatat AT_SYMLINK_NOFOLLOW tells which; with
// O_PATH alone the link itself is opened, and fstat says so. O_CREAT|O_EXCL never follows a link (EEXIST).
func noFollow(dir *sys.FD, name string, flags int, mode uint32) (*sys.FD, error) {
	if name == ".." || strings.ContainsRune(name, '/') {
		return nil, unix.EXDEV
	}
	fd, err := dir.Openat(name, flags|unix.O_NOFOLLOW, mode)
	switch {
	case errors.Is(err, unix.ENOTDIR) && flags&unix.O_DIRECTORY != 0:
		var st unix.Stat_t
		if dir.Fstatat(name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return nil, unix.ELOOP
		}
	case err == nil && flags&unix.O_PATH != 0:
		var st unix.Stat_t
		if err := fd.Fstat(&st); err != nil || st.Mode&unix.S_IFMT == unix.S_IFLNK {
			_ = fd.Close() // an O_PATH descriptor: nothing to flush
			if err != nil {
				return nil, err
			}
			return nil, unix.ELOOP
		}
	}
	return fd, err
}
