// SPDX-License-Identifier: AGPL-3.0-only

package beneath

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// fixture is a root folder and an outside folder, each a t.TempDir() with its links resolved; outside holds one file,
// keep, that no call may change.
type fixture struct {
	root, outside string
	fd            *sys.FD
}

const keepText = "outside\n"

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{root: realDir(t), outside: realDir(t)}
	if err := os.WriteFile(filepath.Join(f.outside, "keep"), []byte(keepText), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := Root(f.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	f.fd = fd
	return f
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// in is p beneath the root.
func (f *fixture) in(p string) string { return filepath.Join(f.root, filepath.FromSlash(p)) }

// outsideUntouched fails the test when the outside folder holds anything but keep, or keep changed.
func (f *fixture) outsideUntouched(t *testing.T) {
	t.Helper()
	var names []string
	_ = filepath.WalkDir(f.outside, func(p string, d os.DirEntry, err error) error {
		if p != f.outside {
			names = append(names, strings.TrimPrefix(p, f.outside+"/"))
		}
		return nil
	})
	if !slices.Equal(names, []string{"keep"}) {
		t.Errorf("the outside folder changed: %q", names)
	}
	if b, err := os.ReadFile(filepath.Join(f.outside, "keep")); err != nil || string(b) != keepText {
		t.Errorf("outside/keep changed: %q, %v", b, err)
	}
}

func mkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, p string) {
	t.Helper()
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, p, text string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// branches runs fn three times: with openat2 as the kernel answers it, and with the seam answering every openat2 ENOSYS
// (a kernel before 5.6, tego's own run filter) and EPERM (a container profile that predates it), so the fallback
// walk gives every answer too. A refused branch must have been taken: the seam counts its calls.
func branches(t *testing.T, fn func(t *testing.T)) {
	t.Helper()
	for _, b := range []struct {
		name  string
		errno unix.Errno
	}{{"openat2", 0}, {"ENOSYS", unix.ENOSYS}, {"EPERM", unix.EPERM}} {
		t.Run(b.name, func(t *testing.T) {
			if b.errno == 0 {
				fd, err := unix.Openat2(unix.AT_FDCWD, "/", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC})
				if refused(err) {
					t.Skipf("this host answers openat2 %v: the refused branches cover the walk", err)
				}
				if d, err := sys.Own(fd, err); err == nil {
					_ = d.Close() // an O_PATH descriptor of "/": nothing to flush
				}
				fn(t)
				return
			}
			calls := 0
			prev := openat2
			openat2 = func(*sys.FD, string, *unix.OpenHow) (*sys.FD, error) { calls++; return nil, b.errno }
			t.Cleanup(func() { openat2 = prev })
			fn(t)
			if calls == 0 {
				t.Error("the seam was never asked: the fallback branch was not taken")
			}
		})
	}
}

// onStep sets afterStep for the test.
func onStep(t *testing.T, fn func(rel string)) {
	t.Helper()
	afterStep = fn
	t.Cleanup(func() { afterStep = nil })
}

const (
	createFlags = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL
	appendFlags = unix.O_WRONLY | unix.O_APPEND | unix.O_CREAT
)

// TestRefusals: every way a path beneath the root could lead out of it, or reach what is not a regular file, is
// refused with the errno the kernel gives openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS, the error names the component,
// nothing is made where a link leads, and nothing outside the root changes; on both branches.
func TestRefusals(t *testing.T) {
	type call func(f *fixture) error
	open := func(rel string, flags int) call {
		return func(f *fixture) error {
			fd, _, err := Open(context.Background(), f.fd, f.root, rel, Options{Flags: flags, Mode: 0o644, DirMode: 0o755})
			if err == nil {
				_ = fd.Close()
			}
			return err
		}
	}
	mkdirAll := func(rel string) call {
		return func(f *fixture) error {
			_, err := MkdirAll(context.Background(), f.fd, f.root, rel, 0o755)
			return err
		}
	}
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, f *fixture)
		call  call
		want  error
		words string // in the error, with the root's path for <root>
	}{
		{"a link on the way pointing outside", func(t *testing.T, f *fixture) { symlink(t, f.outside, f.in("a")) },
			open("a/new", createFlags), unix.ELOOP, "<root>/a is a symbolic link where a folder was expected"},
		{"a link on the way pointing inside", func(t *testing.T, f *fixture) {
			mkdir(t, f.in("real"))
			symlink(t, f.in("real"), f.in("a"))
		}, open("a/new", createFlags), unix.ELOOP, "<root>/a is a symbolic link where a folder was expected"},
		{"a relative link on the way pointing inside", func(t *testing.T, f *fixture) {
			mkdir(t, f.in("real"))
			symlink(t, "real", f.in("a"))
		}, mkdirAll("a/b"), unix.ELOOP, "<root>/a is a symbolic link where a folder was expected"},
		{"a dangling link where a folder is to be made", func(t *testing.T, f *fixture) {
			symlink(t, filepath.Join(f.outside, "not-yet"), f.in("a"))
		}, mkdirAll("a/b"), unix.ELOOP, "<root>/a is a symbolic link where a folder was expected"},
		{"a link where the last folder is to be made", func(t *testing.T, f *fixture) {
			mkdir(t, f.in("a"))
			symlink(t, f.outside, f.in("a/b"))
		}, mkdirAll("a/b"), unix.ELOOP, "<root>/a/b is a symbolic link where a folder was expected"},
		{"a link at the name of an exclusive create", func(t *testing.T, f *fixture) {
			symlink(t, filepath.Join(f.outside, "keep"), f.in("f"))
		}, open("f", createFlags), unix.EEXIST, "create <root>/f: file exists"},
		{"a dangling link at the name of an exclusive create", func(t *testing.T, f *fixture) {
			symlink(t, filepath.Join(f.outside, "not-yet"), f.in("f"))
		}, open("f", createFlags), unix.EEXIST, "create <root>/f: file exists"},
		{"a link at the name of an append", func(t *testing.T, f *fixture) {
			symlink(t, filepath.Join(f.outside, "keep"), f.in("f"))
		}, open("f", appendFlags), unix.ELOOP, "<root>/f is a symbolic link where a file was expected"},
		{"a link at the name of a truncate", func(t *testing.T, f *fixture) {
			symlink(t, filepath.Join(f.outside, "keep"), f.in("f"))
		}, open("f", unix.O_WRONLY|unix.O_TRUNC), unix.ELOOP, "<root>/f is a symbolic link where a file was expected"},
		{"a dangling link at the name of an append", func(t *testing.T, f *fixture) {
			symlink(t, filepath.Join(f.outside, "not-yet"), f.in("f"))
		}, open("f", appendFlags), unix.ELOOP, "<root>/f is a symbolic link where a file was expected"},
		{"a .. that climbs out", nil, open("a/../../x", createFlags), unix.EXDEV, "a/../../x is not a path beneath"},
		{"a .. that stays inside", func(t *testing.T, f *fixture) { mkdir(t, f.in("a")) },
			mkdirAll("a/../b"), unix.EXDEV, "is not a path beneath"},
		{"an absolute relative path", nil, open(filepath.Join(os.TempDir(), "x"), createFlags), unix.EXDEV, "is not a path beneath"},
		{"a path that is not clean", nil, mkdirAll("a//b"), unix.EINVAL, "invalid argument"},
		{"a FIFO at the name of an append", func(t *testing.T, f *fixture) {
			if err := unix.Mkfifo(f.in("f"), 0o600); err != nil {
				t.Skip("no mkfifo:", err)
			}
		}, open("f", appendFlags), ErrNotRegular, "<root>/f is a named pipe, not a regular file"},
		{"a FIFO at the name of a read", func(t *testing.T, f *fixture) {
			if err := unix.Mkfifo(f.in("f"), 0o600); err != nil {
				t.Skip("no mkfifo:", err)
			}
		}, open("f", unix.O_RDONLY), ErrNotRegular, "<root>/f is a named pipe, not a regular file"},
		{"a device at the name", nil, func(*fixture) error {
			dev, err := Root("/dev")
			if err != nil {
				return err
			}
			defer func() { _ = dev.Close() }()
			fd, _, err := Open(context.Background(), dev, "/dev", "null", Options{Flags: unix.O_WRONLY | unix.O_APPEND})
			if err == nil {
				_ = fd.Close()
			}
			return err
		}, ErrNotRegular, "/dev/null is a device, not a regular file"},
		{"a folder at the name of a read", func(t *testing.T, f *fixture) { mkdir(t, f.in("f")) },
			open("f", unix.O_RDONLY), ErrNotRegular, "<root>/f is a folder, not a regular file"},
		{"a file with another name, to be written", func(t *testing.T, f *fixture) {
			if err := os.Link(filepath.Join(f.outside, "keep"), f.in("f")); err != nil {
				t.Skip("no hard link between two temporary folders:", err)
			}
		}, open("f", appendFlags), ErrLinked, "<root>/f: has another name"},
		{"a file on the way", func(t *testing.T, f *fixture) { write(t, f.in("a"), "x\n") },
			open("a/new", createFlags), unix.ENOTDIR, "<root>/a is not a folder"},
		{"a component too long", nil, open(strings.Repeat("n", 256)+"/f", createFlags), unix.ENAMETOOLONG, "file name too long"},
		{"a final name too long", nil, open(strings.Repeat("n", 256), createFlags), unix.ENAMETOOLONG, "file name too long"},
		{"a file that is not there, with no O_CREAT", nil, open("absent", unix.O_RDONLY), unix.ENOENT, "open <root>/absent"},
		{"a flag that is not a file's", nil, open("f", unix.O_RDONLY|unix.O_DIRECTORY), unix.EINVAL, "invalid argument"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			branches(t, func(t *testing.T) {
				f := newFixture(t)
				if tc.plant != nil {
					tc.plant(t, f)
				}
				err := tc.call(f)
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if words := strings.ReplaceAll(tc.words, "<root>", f.root); !strings.Contains(err.Error(), words) {
					t.Errorf("the error %q does not say %q", err, words)
				}
				var e *Error
				if !errors.As(err, &e) {
					t.Errorf("the error is not an *Error: %T", err)
				}
				f.outsideUntouched(t)
				for _, p := range []string{"real/new", "real/b", "a/new"} { // where a followed link inside would have led
					if _, err := os.Lstat(f.in(p)); err == nil {
						t.Errorf("%s was made through a link", p)
					}
				}
			})
		})
	}
}

// TestAccepts: what a caller asks for beneath the root is made or opened there, with the folders made on the way
// reported parent first, on both branches.
func TestAccepts(t *testing.T) {
	branches(t, func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		old := unix.Umask(0o022)
		t.Cleanup(func() { unix.Umask(old) })

		// An exclusive create, its folders made on the way, with the mode as open(2) applies it.
		fd, made, err := Open(ctx, f.fd, f.root, "x/y/new", Options{Flags: createFlags, Mode: 0o666, DirMode: 0o755})
		if err != nil || !slices.Equal(made, []string{"x", "x/y"}) {
			t.Fatalf("Open = %v, made %q", err, made)
		}
		writeThrough(t, fd, "made\n")
		if fi, err := os.Lstat(f.in("x/y/new")); err != nil || fi.Mode() != 0o644 || readFile(t, f.in("x/y/new")) != "made\n" {
			t.Fatalf("x/y/new: %v %v", fi, err)
		}
		if fi, err := os.Lstat(f.in("x")); err != nil || fi.Mode() != os.ModeDir|0o755 {
			t.Fatalf("x: %v %v", fi, err)
		}
		// Again: the name is taken, and nothing is made.
		if _, made, err := Open(ctx, f.fd, f.root, "x/y/new", Options{Flags: createFlags, Mode: 0o644, DirMode: 0o755}); !errors.Is(err, unix.EEXIST) || made != nil {
			t.Fatalf("a second exclusive create = %v, made %q", err, made)
		}
		// Without DirMode a missing folder is ENOENT.
		if _, _, err := Open(ctx, f.fd, f.root, "nope/new", Options{Flags: createFlags, Mode: 0o644}); !errors.Is(err, unix.ENOENT) {
			t.Fatalf("a missing folder with no DirMode = %v", err)
		}
		// O_CREAT alone: opens the file that is there, for an append; creates one where nothing is.
		fd, made, err = Open(ctx, f.fd, f.root, "x/y/new", Options{Flags: appendFlags, Mode: 0o644})
		if err != nil || made != nil {
			t.Fatalf("append open = %v, %q", err, made)
		}
		writeThrough(t, fd, "more\n")
		if got := readFile(t, f.in("x/y/new")); got != "made\nmore\n" {
			t.Fatalf("after the append: %q", got)
		}
		fd, _, err = Open(ctx, f.fd, f.root, "x/fresh", Options{Flags: appendFlags, Mode: 0o600})
		if err != nil {
			t.Fatal(err)
		}
		writeThrough(t, fd, "fresh\n")
		if fi, err := os.Lstat(f.in("x/fresh")); err != nil || fi.Mode() != 0o600 {
			t.Fatalf("x/fresh: %v %v", fi, err)
		}
		// A read of a file that is there, and a truncate.
		fd, _, err = Open(ctx, f.fd, f.root, "x/y/new", Options{Flags: unix.O_RDONLY})
		if err != nil {
			t.Fatal(err)
		}
		if got := readThrough(t, fd); got != "made\nmore\n" {
			t.Fatalf("read: %q", got)
		}
		fd, _, err = Open(ctx, f.fd, f.root, "x/y/new", Options{Flags: unix.O_WRONLY | unix.O_TRUNC})
		if err != nil {
			t.Fatal(err)
		}
		writeThrough(t, fd, "")
		if got := readFile(t, f.in("x/y/new")); got != "" {
			t.Fatalf("after O_TRUNC: %q", got)
		}

		// MkdirAll: what is there is used, what is missing is made.
		if made, err := MkdirAll(ctx, f.fd, f.root, "x/y", 0o755); err != nil || made != nil {
			t.Fatalf("MkdirAll of folders that exist = %q, %v", made, err)
		}
		if made, err := MkdirAll(ctx, f.fd, f.root, "x/z/w", 0o700); err != nil || !slices.Equal(made, []string{"x/z", "x/z/w"}) {
			t.Fatalf("MkdirAll = %q, %v", made, err)
		}
		if made, err := MkdirAll(ctx, f.fd, f.root, ".", 0o700); err != nil || made != nil {
			t.Fatalf("MkdirAll of the root = %q, %v", made, err)
		}

		// Walk and Root reach the same folder.
		d, err := Walk(f.fd, f.root, "x/z/w")
		if err != nil {
			t.Fatal(err)
		}
		e, err := Root(f.in("x/z/w"))
		if err != nil {
			t.Fatal(err)
		}
		if !same(t, d, e) {
			t.Error("Walk and Root opened different folders")
		}
		_, _ = d.Close(), e.Close()
		f.outsideUntouched(t)
	})
}

// TestRootNamesTheLink: a symbolic link anywhere on a root's path is refused, and the error names the link, the
// project folder's own name included.
func TestRootNamesTheLink(t *testing.T) {
	branches(t, func(t *testing.T) {
		base := realDir(t)
		mkdir(t, filepath.Join(base, "real", "proj"))
		symlink(t, filepath.Join(base, "real"), filepath.Join(base, "via"))
		symlink(t, filepath.Join(base, "real", "proj"), filepath.Join(base, "proj"))
		for p, link := range map[string]string{
			filepath.Join(base, "via", "proj"): filepath.Join(base, "via"),
			filepath.Join(base, "proj"):        filepath.Join(base, "proj"),
		} {
			_, err := Root(p)
			if !errors.Is(err, unix.ELOOP) || !strings.Contains(err.Error(), link+" is a symbolic link where a folder was expected") {
				t.Errorf("Root(%s) = %v; want the link %s named", p, err, link)
			}
		}
		if _, err := Root("relative"); !errors.Is(err, unix.EINVAL) {
			t.Errorf("Root of a relative path = %v", err)
		}
	})
}

// TestSwapBetweenSteps: a process that changes the tree between two steps of the walk (the hook stands in for it, with
// no clock) cannot lead a create out of the root: a component swapped for a link, inside or out, or for a file, is
// refused; a real folder renamed into the path is used, beneath the root; a folder the walk holds, moved out of the
// root, fails the call and what it made there is removed. On both branches.
func TestSwapBetweenSteps(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   string // the step after which the hook swaps
		swap func(t *testing.T, f *fixture)
		mk   bool  // MkdirAll a/b/c rather than Open a/b/f
		want error // nil: the create lands beneath the root
		land string
	}{
		{name: "the next folder swapped for a link out", at: "a", swap: func(t *testing.T, f *fixture) {
			swapForLink(t, f.in("a/b"), f.outside)
		}, want: unix.ELOOP},
		{name: "the next folder swapped for a link in", at: "a", swap: func(t *testing.T, f *fixture) {
			mkdir(t, f.in("other"))
			swapForLink(t, f.in("a/b"), f.in("other"))
		}, want: unix.ELOOP},
		{name: "the next folder swapped for a file", at: "a", swap: func(t *testing.T, f *fixture) {
			mustRename(t, f.in("a/b"), f.in("a/b.moved"))
			write(t, f.in("a/b"), "x\n")
		}, want: unix.ENOTDIR},
		{name: "the folder to be made swapped for a link out", at: "a/b", mk: true, swap: func(t *testing.T, f *fixture) {
			symlink(t, f.outside, f.in("a/b/c"))
		}, want: unix.ELOOP},
		{name: "a real folder renamed into the path", at: "a", swap: func(t *testing.T, f *fixture) {
			mkdir(t, f.in("other"))
			mustRename(t, f.in("a/b"), f.in("a/b.moved"))
			mustRename(t, f.in("other"), f.in("a/b"))
		}, land: "a/b/f"},
		{name: "a held folder moved out of the root", at: "a/b", swap: func(t *testing.T, f *fixture) {
			mustRename(t, f.in("a"), filepath.Join(f.outside, "a"))
		}, want: ErrMoved},
		{name: "a held folder moved out of the root before its folder is made", at: "a/b", mk: true, swap: func(t *testing.T, f *fixture) {
			mustRename(t, f.in("a"), filepath.Join(f.outside, "a"))
		}, want: ErrMoved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			branches(t, func(t *testing.T) {
				f := newFixture(t)
				mkdir(t, f.in("a/b"))
				swapped := false
				onStep(t, func(rel string) {
					if rel == tc.at && !swapped {
						swapped = true
						tc.swap(t, f)
					}
				})
				var err error
				if tc.mk {
					_, err = MkdirAll(context.Background(), f.fd, f.root, "a/b/c", 0o755)
				} else {
					var fd *sys.FD
					fd, _, err = Open(context.Background(), f.fd, f.root, "a/b/f", Options{Flags: createFlags, Mode: 0o644})
					if err == nil {
						_ = fd.Close()
					}
				}
				if !swapped {
					t.Fatal("the hook never ran at " + tc.at)
				}
				if tc.want == nil {
					if err != nil {
						t.Fatal(err)
					}
					if _, err := os.Lstat(f.in(tc.land)); err != nil {
						t.Errorf("%s not beneath the root: %v", tc.land, err)
					}
				} else if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if tc.want == ErrMoved {
					// The held folder is outside now; what the call made in it is gone, so outside holds the moved
					// folders alone.
					for _, p := range []string{"a/b/f", "a/b/c"} {
						if _, err := os.Lstat(filepath.Join(f.outside, p)); err == nil {
							t.Errorf("%s was left outside the root", p)
						}
					}
					mustRename(t, filepath.Join(f.outside, "a"), f.in("a.back"))
				}
				f.outsideUntouched(t)
			})
		})
	}
}

// TestFileSwappedAfterTheLook: a file that is there and looked regular, swapped before the open for a FIFO, a link or
// another file, is never opened for writing through: the open is refused.
func TestFileSwappedAfterTheLook(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap func(t *testing.T, f *fixture)
		want error
	}{
		{"for another file", func(t *testing.T, f *fixture) {
			mustRename(t, f.in("a/f"), f.in("a/f.moved"))
			write(t, f.in("a/f"), "theirs\n")
		}, ErrChanged},
		{"for a link out", func(t *testing.T, f *fixture) {
			mustRename(t, f.in("a/f"), f.in("a/f.moved"))
			symlink(t, filepath.Join(f.outside, "keep"), f.in("a/f"))
		}, unix.ELOOP},
		{"for a FIFO", func(t *testing.T, f *fixture) {
			mustRename(t, f.in("a/f"), f.in("a/f.moved"))
			if err := unix.Mkfifo(f.in("a/f"), 0o600); err != nil {
				t.Skip("no mkfifo:", err)
			}
		}, nil}, // ENXIO (a FIFO with no reader, O_NONBLOCK) or ErrChanged: either way, refused
	} {
		t.Run(tc.name, func(t *testing.T) {
			branches(t, func(t *testing.T) {
				f := newFixture(t)
				mkdir(t, f.in("a"))
				write(t, f.in("a/f"), "mine\n")
				onStep(t, func(rel string) {
					if rel == "a/f" {
						tc.swap(t, f)
					}
				})
				fd, _, err := Open(context.Background(), f.fd, f.root, "a/f", Options{Flags: unix.O_WRONLY | unix.O_TRUNC})
				if err == nil {
					_ = fd.Close()
					t.Fatal("the open went through")
				}
				if tc.want != nil && !errors.Is(err, tc.want) {
					t.Errorf("err = %v, want %v", err, tc.want)
				}
				if got := readFile(t, f.in("a/f.moved")); got != "mine\n" {
					t.Errorf("the first file changed: %q", got)
				}
				f.outsideUntouched(t)
			})
		})
	}
}

// TestCancelledBeforeMkdir: a cancelled context makes nothing.
func TestCancelledBeforeMkdir(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if made, err := MkdirAll(ctx, f.fd, f.root, "a/b", 0o755); !errors.Is(err, context.Canceled) || made != nil {
		t.Fatalf("MkdirAll = %q, %v", made, err)
	}
	if _, _, err := Open(ctx, f.fd, f.root, "f", Options{Flags: createFlags, Mode: 0o644}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open = %v", err)
	}
	if es, _ := os.ReadDir(f.root); len(es) != 0 {
		t.Errorf("made after the cancel: %v", es)
	}
}

func swapForLink(t *testing.T, p, target string) {
	t.Helper()
	mustRename(t, p, p+".moved")
	symlink(t, target, p)
}

func mustRename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeThrough(t *testing.T, fd *sys.FD, text string) {
	t.Helper()
	f, err := fd.Release("test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func readThrough(t *testing.T, fd *sys.FD) string {
	t.Helper()
	f, err := fd.Release("test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func same(t *testing.T, a, b *sys.FD) bool {
	t.Helper()
	var x, y unix.Stat_t
	if err := a.Fstat(&x); err != nil {
		t.Fatal(err)
	}
	if err := b.Fstat(&y); err != nil {
		t.Fatal(err)
	}
	return x.Dev == y.Dev && x.Ino == y.Ino
}

// TestTruncateOnlyBeneathTheRoot: a file that is there is emptied (O_TRUNC) only once the folder it is in is known to
// be beneath the root still: a held folder moved out of the root before the open fails the call, and the file, now
// outside, keeps its bytes.
func TestTruncateOnlyBeneathTheRoot(t *testing.T) {
	branches(t, func(t *testing.T) {
		f := newFixture(t)
		mkdir(t, f.in("a/b"))
		write(t, f.in("a/b/f"), "mine\n")
		onStep(t, func(rel string) {
			if rel == "a/b" {
				mustRename(t, f.in("a"), filepath.Join(f.outside, "a"))
			}
		})
		fd, _, err := Open(context.Background(), f.fd, f.root, "a/b/f", Options{Flags: unix.O_WRONLY | unix.O_TRUNC})
		if err == nil {
			_ = fd.Close()
		}
		if !errors.Is(err, ErrMoved) {
			t.Errorf("err = %v, want ErrMoved", err)
		}
		if got := readFile(t, filepath.Join(f.outside, "a/b/f")); got != "mine\n" {
			t.Errorf("the file moved out of the root was truncated: %q", got)
		}
		mustRename(t, filepath.Join(f.outside, "a"), f.in("a.back"))
		f.outsideUntouched(t)
	})
}

// TestWalkConfirmedFailsWhenTheHeldFolderWasMoved: a folder that exists, moved out of the root after the walk held it
// and before the check, fails WalkConfirmed with ErrMoved, where Walk (which makes no check) returns the moved folder;
// with nothing moved it returns the folder.
func TestWalkConfirmedFailsWhenTheHeldFolderWasMoved(t *testing.T) {
	branches(t, func(t *testing.T) {
		f := newFixture(t)
		mkdir(t, f.in("a/b"))
		d, err := WalkConfirmed(context.Background(), f.fd, f.root, "a/b")
		if err != nil {
			t.Fatalf("nothing moved: %v", err)
		}
		_ = d.Close()
		for _, confirmed := range []bool{false, true} {
			swapped := false
			onStep(t, func(rel string) {
				if rel == "a/b" && !swapped {
					swapped = true
					mustRename(t, f.in("a"), filepath.Join(f.outside, "a"))
				}
			})
			if confirmed {
				d, err = WalkConfirmed(context.Background(), f.fd, f.root, "a/b")
			} else {
				d, err = Walk(f.fd, f.root, "a/b")
			}
			if !swapped {
				t.Fatal("the hook never ran")
			}
			switch {
			case confirmed && !errors.Is(err, ErrMoved):
				t.Errorf("WalkConfirmed after the move = %v, want ErrMoved", err)
			case !confirmed && err != nil:
				t.Errorf("Walk after the move = %v, want the moved folder with no check", err)
			}
			if err == nil {
				_ = d.Close()
			}
			mustRename(t, filepath.Join(f.outside, "a"), f.in("a"))
		}
	})
}
