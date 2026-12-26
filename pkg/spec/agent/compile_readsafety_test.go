// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The tests of this file compile with the fixture's own compile and no clock of their own. Before a compile's reads
// of what an agent plants were bounded, a planted FIFO or lease made one hang, and each test here ran its compile
// under a fixed 10 s; a test that only did much work then failed on a busy machine, for the machine's sake. A compile
// that hangs now ends with the test binary's own timeout, which names the test it was in. Where the bound is itself
// what a test holds (a call must not wait for something an agent holds), it is beforeTheLeaseBreaks.

// leased writes a file and takes a write lease on it, as the owner of any file may (F_SETLEASE): the next
// open of it for reading breaks the lease, and one without O_NONBLOCK waits for the break, lease-break-time,
// 45 s by default, while the holder does not give it up. An agent can hold one on its own files while its run
// is live, which is when a second run's compile reads them. "" when this machine grants no lease (leases
// disabled, or a file system without them), and the caller skips that row alone.
func leased(t *testing.T, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "leased")
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatal(err)
	}
	if !leaseOn(t, p) {
		return ""
	}
	return p
}

// leaseOn takes a write lease on the existing file at p through an O_RDONLY descriptor, which is all its
// owner needs, held until the test ends; false when this machine grants none, and the caller skips that row.
func leaseOn(t *testing.T, p string) bool {
	t.Helper()
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		_ = unix.Close(fd)
		t.Logf("no write lease on %s here, that row is skipped: %v", p, err)
		return false
	}
	t.Cleanup(func() {
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_UNLCK)
		_ = unix.Close(fd)
	})
	return true
}

// mqueueFile creates a POSIX message queue and returns its file under /dev/mqueue: a regular file, of size
// 80, on a file system that is neither a kernel interface list's nor one that stores data, which reads as a
// line of queue statistics. It is the plainest file an unprivileged user can make on such a file system.
// "" when no mqueue file system is mounted at /dev/mqueue, and the caller skips that row alone.
func mqueueFile(t *testing.T) string {
	t.Helper()
	if fi, err := os.Stat("/dev/mqueue"); err != nil || !fi.IsDir() {
		t.Log("no /dev/mqueue here, that row is skipped")
		return ""
	}
	name := "tego-test-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	fd, _, errno := unix.Syscall6(unix.SYS_MQ_OPEN, uintptr(unsafe.Pointer(p)), unix.O_CREAT|unix.O_EXCL|unix.O_RDONLY|unix.O_CLOEXEC, 0o600, 0, 0, 0)
	if errno != 0 {
		t.Logf("mq_open: %v, that row is skipped", errno)
		return ""
	}
	t.Cleanup(func() {
		_ = unix.Close(int(fd))
		_, _, _ = unix.Syscall(unix.SYS_MQ_UNLINK, uintptr(unsafe.Pointer(p)), 0, 0)
		runtime.KeepAlive(p)
	})
	return "/dev/mqueue/" + name
}

// beforeTheLeaseBreaks is how long a call that must not wait for something an agent holds is given before a test
// says it waits. The one finite wait among the things these tests plant is a reader's open of a file under a write
// lease, which the kernel ends after the lease-break time (45 s unless the machine says otherwise); a FIFO nobody
// writes, /proc/kmsg and a pipe that answers EAGAIN block for ever. Two thirds of that time tells a call that waited
// for the break from one that did not, and is no bound on work: a call that works returns in milliseconds and never
// pays it, where a fixed few seconds failed a working call on a machine busy enough. It is this package's own
// because pkg/spec imports nothing of internal/, its tests included, so the tree's wait ceiling is out of reach.
func beforeTheLeaseBreaks() time.Duration {
	wait := 45 * time.Second
	if b, err := os.ReadFile("/proc/sys/fs/lease-break-time"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			wait = time.Duration(n) * time.Second
		}
	}
	return wait * 2 / 3
}

// within runs f and fails the test when it has not returned beforeTheLeaseBreaks: f waits for what an agent holds.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	ceiling := beforeTheLeaseBreaks()
	select {
	case <-done:
	case <-time.After(ceiling):
		t.Fatalf("%s did not return within %s: it waits for something an agent can hold", what, ceiling)
	}
}

// TestReadInterpAndShebangRefuse is I6 for R8's reads: ReadInterp and ReadShebang open the command, an mcp
// command and every exec.allow entry, which often lie in the worktree, and the Landlock tier's Prepare opens
// them again. Through os.Open a FIFO there blocked the operator's next compile (and the run's Prepare) in
// open(2) for ever, /dev/zero was a device's open, and a file under a write lease held it for the
// lease-break time. Each must now return at once with an error that is no verdict on the content, neither
// ErrNotELF nor ErrMalformedELF, so compile says it could not read the file rather than that it is a script
// or a broken binary; and so must a regular file on a file system that is not known to store data, which a
// list of file systems to skip would have let through.
func TestReadInterpAndShebangRefuse(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o755); err != nil {
		t.Fatal(err)
	}
	zero := filepath.Join(dir, "zero")
	if err := os.Symlink("/dev/zero", zero); err != nil {
		t.Fatal(err)
	}
	kmsg := filepath.Join(dir, "kmsg")
	if err := os.Symlink("/proc/kmsg", kmsg); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, path string }{
		{"a FIFO", fifo},
		{"a link to /dev/zero", zero},
		{"a link to /proc/kmsg", kmsg},
		{"a directory", dir},
		{"a file under a write lease", leased(t, elf64("/lib64/ld-linux-x86-64.so.2", 1))},
		{"a message queue", mqueueFile(t)},
	}
	for _, tc := range cases {
		if tc.path == "" {
			continue
		}
		within(t, "ReadInterp("+tc.name+")", func() {
			if got, err := ReadInterp(tc.path); err == nil || errors.Is(err, ErrNotELF) || errors.Is(err, ErrMalformedELF) {
				t.Errorf("ReadInterp(%s) = %q, %v; want an error that is no verdict on the content", tc.name, got, err)
			}
		})
		within(t, "ReadShebang("+tc.name+")", func() {
			if interp, _, ok, err := ReadShebang(tc.path); err == nil {
				t.Errorf("ReadShebang(%s) = %q, %v, nil; want an error", tc.name, interp, ok)
			}
		})
	}
	// The same reads of an ordinary binary and script are unchanged.
	bin := filepath.Join(dir, "bin")
	if err := os.WriteFile(bin, elf64("/lib64/ld-linux-x86-64.so.2", 3), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadInterp(bin); err != nil || got != "/lib64/ld-linux-x86-64.so.2" {
		t.Errorf("ReadInterp(an ELF) = %q, %v", got, err)
	}
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!/usr/bin/env python3\n"+strings.Repeat("x", 1<<20)), 0o755); err != nil {
		t.Fatal(err)
	}
	if interp, arg, ok, err := ReadShebang(script); err != nil || !ok || interp != "/usr/bin/env" || arg != "python3" {
		t.Errorf("ReadShebang(a 1 MiB script) = %q, %q, %v, %v", interp, arg, ok, err)
	}
	if _, err := ReadInterp(script); !errors.Is(err, ErrNotELF) {
		t.Errorf("ReadInterp(a script) = %v, want ErrNotELF", err)
	}
}

// errReaderAt answers every read with err, as a descriptor under a lock or a lease answers EAGAIN.
type errReaderAt struct{ err error }

func (r errReaderAt) ReadAt([]byte, int64) (int, error) { return 0, r.err }

// shortThenErr serves data and answers err for any read past it.
type shortThenErr struct {
	data []byte
	err  error
}

func (r shortThenErr) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > int64(len(r.data)) {
		return 0, r.err
	}
	return copy(p, r.data[off:]), nil
}

// TestReadInterpReturnsReadErrors pins that readInterp tells a file it could not read from one whose content
// it judged: an error other than the end of the file is returned as it is, at the identification bytes and
// past them. It answered ErrNotELF for the first, so compile took a file it never read for a script, and the
// Landlock tier checked its #! instead of failing the run.
func TestReadInterpReturnsReadErrors(t *testing.T) {
	if _, err := readInterp(errReaderAt{syscall.EAGAIN}); !errors.Is(err, syscall.EAGAIN) {
		t.Errorf("an unreadable file: %v, want EAGAIN", err)
	}
	head := elf64("/lib64/ld-linux-x86-64.so.2", 3)[:70]
	if _, err := readInterp(shortThenErr{head, syscall.EIO}); !errors.Is(err, syscall.EIO) {
		t.Errorf("a read error past the header: %v, want EIO", err)
	}
	if _, err := readInterp(shortThenErr{head, io.EOF}); !errors.Is(err, ErrMalformedELF) {
		t.Errorf("a file that ends in the program headers: %v, want ErrMalformedELF", err)
	}
	// An e_phentsize past the fields read is the stride between headers, not more to read.
	wide := elf64("/lib64/ld.so", 1)
	wide[54], wide[55] = 0xff, 0xff
	r := &countingReaderAt{data: wide}
	_, _ = readInterp(r)
	if r.n > maxELFRead {
		t.Errorf("read %d bytes of a header claiming e_phentsize 65535, over maxELFRead %d", r.n, maxELFRead)
	}
}

// countingReaderAt is a bytes reader that counts what is asked of it.
type countingReaderAt struct {
	data []byte
	n    int
}

func (r *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	r.n += len(p)
	if off >= int64(len(r.data)) {
		return 0, io.EOF
	}
	n := copy(p, r.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// interruptReads makes the first n reads through sysRead and sysPread answer with instead of reading, for the
// rest of the test, and returns the count of reads made.
func interruptReads(t *testing.T, n int, with error) *int {
	t.Helper()
	read, pread := sysRead, sysPread
	t.Cleanup(func() { sysRead, sysPread = read, pread })
	calls := 0
	sysRead = func(fd int, p []byte) (int, error) {
		if calls++; calls <= n {
			return 0, with
		}
		return read(fd, p)
	}
	sysPread = func(fd int, p []byte, off int64) (int, error) {
		if calls++; calls <= n {
			return 0, with
		}
		return pread(fd, p, off)
	}
	return &calls
}

// TestReadRetriesEINTR pins the read loops' answer to an interrupted read. A FUSE or network file system
// answers EINTR when a signal arrives while the read waits on its daemon or server, and os.File retried it;
// readBounded and preadFull refused it, so ReadInterp and ReadShebang failed a run on such a mount at
// Prepare (exit 125) now and then, and compile warned malformed-elf. EINTR is now retried up to maxEINTR
// times in one read loop and refused past that; EAGAIN, the answer of a lease or a lock the file's owner
// holds, is still refused at once.
func TestReadRetriesEINTR(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh -e\necho\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "python")
	if err := os.WriteFile(bin, elf64("/lib64/ld-fake.so.2", 3), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		n     int
		with  error
		ok    bool
		calls int // reads made before the refusal, 0 when it reads through
	}{
		{"EINTR up to the retries", maxEINTR, unix.EINTR, true, 0},
		{"EINTR past the retries", maxEINTR + 1, unix.EINTR, false, maxEINTR + 1},
		{"EAGAIN at once", maxEINTR, unix.EAGAIN, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(what string, err error, calls *int) {
				t.Helper()
				switch {
				case tc.ok && err != nil:
					t.Errorf("%s: %v; want the read retried through %d interruptions", what, err, tc.n)
				case !tc.ok && !errors.Is(err, tc.with):
					t.Errorf("%s: %v; want %v", what, err, tc.with)
				case !tc.ok && *calls != tc.calls:
					t.Errorf("%s: refused after %d reads; want %d", what, *calls, tc.calls)
				}
			}
			calls := interruptReads(t, tc.n, tc.with)
			data, err := readSmallErr(script, 64, true)
			check("readSmallErr", err, calls)
			if tc.ok && string(data) != "#!/bin/sh -e\necho\n" {
				t.Errorf("readSmallErr = %q", data)
			}

			calls = interruptReads(t, tc.n, tc.with)
			interp, arg, ok, err := ReadShebang(script)
			check("ReadShebang", err, calls)
			if tc.ok && (!ok || interp != "/bin/sh" || arg != "-e") {
				t.Errorf("ReadShebang = %q %q %v", interp, arg, ok)
			}

			calls = interruptReads(t, tc.n, tc.with)
			loader, err := ReadInterp(bin)
			check("ReadInterp", err, calls)
			if tc.ok && loader != "/lib64/ld-fake.so.2" {
				t.Errorf("ReadInterp = %q", loader)
			}
		})
	}
}

// TestExecPlantedFiles is the R8 half of I6: the command, an mcp command, an exec.allow entry and a script's
// #! interpreter are read to find a loader or an interpreter, and each can be a file the agent planted in a
// write entry before the next compile. As a FIFO, compile blocked in open(2) for ever; linked to /dev/zero, it
// ran a device's open. Each must compile promptly and warn naming the file and why it was not read.
func TestExecPlantedFiles(t *testing.T) {
	cases := []struct {
		name, yaml string
		plant      func(t *testing.T, f *fixture, work string)
		file, why  string
	}{
		{"the command is a FIFO", "command: [\"./work/run.sh\"]\n", func(t *testing.T, f *fixture, work string) {
			mkfifo(t, filepath.Join(work, "run.sh"))
		}, "run.sh", "a FIFO"},
		{"an exec.allow entry is a FIFO", "command: [\"python\"]\nexec:\n  allow: [\"./work/tool\"]\n", func(t *testing.T, f *fixture, work string) {
			mkfifo(t, filepath.Join(work, "tool"))
		}, "tool", "a FIFO"},
		{"an mcp command is a FIFO", "command: [\"python\"]\nmcp:\n  - name: srv\n    command: [\"./work/srv\"]\n", func(t *testing.T, f *fixture, work string) {
			mkfifo(t, filepath.Join(work, "srv"))
		}, "srv", "a FIFO"},
		{"a script's #! names a FIFO", "command: [\"./work/run.sh\"]\n", func(t *testing.T, f *fixture, work string) {
			mkfifo(t, filepath.Join(work, "interp"))
			f.file(filepath.Join(work, "run.sh"), "#!"+filepath.Join(work, "interp")+"\n", 0o755)
		}, "interp", "a FIFO"},
		{"the command links to /dev/zero", "command: [\"./work/run.sh\"]\n", func(t *testing.T, f *fixture, work string) {
			if err := os.Symlink("/dev/zero", filepath.Join(work, "run.sh")); err != nil {
				t.Fatal(err)
			}
		}, "run.sh", "a character device"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			work := filepath.Join(f.project, "work")
			if err := os.Mkdir(work, 0o755); err != nil {
				t.Fatal(err)
			}
			tc.plant(t, f, work)
			_, ds := f.compile(f.load("version: 0\nname: t\n" + tc.yaml + "fs:\n  write: [\"work/\"]\n"))
			want := filepath.Join(work, tc.file) + ": not a regular file (" + tc.why + ")"
			if !slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeMalformedELF && strings.Contains(d.Message, want) }) {
				t.Errorf("want a malformed-elf warning saying %q:\n%s", want, render(ds))
			}
		})
	}
}

func mkfifo(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestExecKernelFileLinks is R2-1's case on R8's reads: the command, an exec.allow entry and an mcp command
// linked to /proc/kmsg, a regular file of size 0. As root, os.Open of it succeeded and the read, parked by
// Go's poller on its EAGAIN, waited for the next kernel message, so the next compile hung, having consumed the
// unread kernel log. Such an entry is now refused before anything reads it, as an exec entry leading through
// /proc (R8a, exec-proc), and compile returns at once. It needs root to fail, and runs as root in the KVM guest
// (test/vm/kvm-run.sh), after the unread log is drained; as any
// other user it pins the prompt return. The bounded reader's refusal of a file system not known to store data,
// which this test held before R8a, is held by TestExecNonDataFileLinks.
func TestExecKernelFileLinks(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"run", "tool", "srv"} {
		if err := os.Symlink("/proc/kmsg", filepath.Join(work, name)); err != nil {
			t.Fatal(err)
		}
	}
	c := f.load("version: 0\nname: t\ncommand: [\"./work/run\"]\nexec:\n  allow: [\"./work/tool\"]\nmcp:\n  - name: srv\n    command: [\"./work/srv\"]\nfs:\n  write: [\"work/\"]\n")
	var ds []Diagnostic
	within(t, "the compile of a contract whose programs are links to /proc/kmsg", func() {
		_, ds, _ = Compile(c, f.machine, f.opts()...)
	})
	for _, name := range []string{"run", "tool", "srv"} {
		want := filepath.Join(work, name) + " leads through the /proc path /proc/kmsg"
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeExecProc && d.Severity == SeverityError && strings.Contains(d.Message, want)
		}) {
			t.Errorf("want an exec-proc error saying %q:\n%s", want, render(ds))
		}
	}
}

// TestExecNonDataFileLinks: an exec entry that is a link to a file on a file system not known to store data (sysfs
// here) is not read for its ELF header: the bounded reader refuses it, and compile says which file system it is on.
func TestExecNonDataFileLinks(t *testing.T) {
	const target = "/sys/kernel/uevent_seqnum"
	if _, err := os.Stat(target); err != nil {
		t.Skipf("%s: %v", target, err)
	}
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"run", "tool", "srv"} {
		if err := os.Symlink(target, filepath.Join(work, name)); err != nil {
			t.Fatal(err)
		}
	}
	_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"./work/run\"]\nexec:\n  allow: [\"./work/tool\"]\nmcp:\n  - name: srv\n    command: [\"./work/srv\"]\nfs:\n  write: [\"work/\"]\n"))
	for _, name := range []string{"run", "tool", "srv"} {
		want := filepath.Join(work, name) + ": on a file system not known to store data (sysfs, magic 0x62656572)"
		// The fix names the file system as the mount table does, and says it is not on the list.
		fix := "is on sysfs (magic 0x62656572), which is not on the list of file systems Tego reads as data"
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeMalformedELF && strings.Contains(d.Message, want) && strings.Contains(d.Fix, fix)
		}) {
			t.Errorf("want a malformed-elf warning saying %q, with a fix saying %q:\n%s", want, fix, render(ds))
		}
	}
}

// loopWorktrees plants what makes each of R20's probes expensive to resolve in user space: a git directory
// work/g whose config and config.worktree each set 8 distinct core.hooksPath values, and n directories
// work/r<i>, each a worktree of it through a .git file and each holding the link l -> ., so a value
// "l/l/l/.../l" names a path that exists at every length the kernel accepts and loops at every length. value
// returns the i'th value.
func loopWorktrees(t *testing.T, f *fixture, work string, n int, value func(i int) string) {
	t.Helper()
	plantGitDir(t, f, filepath.Join(work, "g"), value)
	for i := 0; i < n; i++ {
		r := filepath.Join(work, "r"+strconv.Itoa(i))
		if err := os.Mkdir(r, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(".", filepath.Join(r, "l")); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(r, ".git"), "gitdir: ../g\n", 0o644)
	}
}

// plantGitDir makes a git directory at gd (HEAD, objects/, refs/, hooks/) whose config and config.worktree
// each set maxHooksValues core.hooksPath values, value(0) to value(2*maxHooksValues-1), all of which the
// search takes up, since each file contributes its last maxHooksValues distinct ones.
func plantGitDir(t *testing.T, f *fixture, gd string, value func(i int) string) {
	t.Helper()
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(gd, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
	for c, name := range []string{"config", "config.worktree"} {
		var b strings.Builder
		for i := 0; i < maxHooksValues; i++ {
			b.WriteString("[core]\n\thooksPath = " + value(c*maxHooksValues+i) + "\n")
		}
		f.file(filepath.Join(gd, name), b.String(), 0o644)
	}
}

// TestDenyWriteProbeCost is the cost of each probe R20's search makes, which its budget counts but did not
// bound: a probed path was resolved with filepath.EvalSymlinks, which follows up to 255 links and re-walks
// the path from the root at every component, before the only check that it existed. The agent chooses the
// core.hooksPath values of a git directory in its write entry, and every planted worktree of that git
// directory probes each value again. Three plants, each within the entry's budget, each took compile from
// under a second to tens of seconds or minutes: 16 values of about 4 KiB through a link loop from a thousand
// worktrees (about 20 s), 16 values naming real directories 1500 levels deep from four hundred worktrees
// (about 50 ms each, some five minutes), and two values of 250 KiB from a thousand worktrees (a minute or
// more). Each must now compile. A value whose walk passes through a link is charged to the search's link budget
// (maxSearchLinks), so the two plants made of links hold one worktree fewer than that budget lets through, sixteen
// walks through a link each (TestDenyWriteSearchLinkBudget holds the refusal past it).
func TestDenyWriteProbeCost(t *testing.T) {
	t.Parallel()
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	// Each worktree probes its 2*maxHooksValues values through its link: 15 worktrees make 240 walks, 16 short of
	// the budget, so no walk the fixture's own folders add can tip the plant into a refusal.
	const linkedWorktrees = maxSearchLinks/(2*maxHooksValues) - 1
	loop := func(n int) string { return strings.TrimSuffix(strings.Repeat("l/", n), "/") }
	// The cost is the thread's own time: by the wall clock of the scans' guard a busy machine would decide.
	compile := func(t *testing.T, f *fixture) *RuleTable {
		t.Helper()
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		var before, after unix.Timespec
		_ = unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &before)
		rt, _ := f.compile(f.load(contract), countsDecide)
		_ = unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &after)
		cost := time.Duration(after.Nano() - before.Nano())
		if t.Logf("compiled in %s", cost); cost > scanGuardTime {
			t.Errorf("the compile costs more than its scans may take, %s", scanGuardTime)
		}
		return rt
	}
	t.Run("4 KiB values through a link loop", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		// config's values make a path past PATH_MAX from any worktree, config.worktree's one within it that
		// passes 40 links: the kernel refuses the first with ENAMETOOLONG and the second with ELOOP.
		loopWorktrees(t, f, work, linkedWorktrees, func(i int) string {
			if i < maxHooksValues {
				return loop(2040 - i)
			}
			return loop(1700 - i)
		})
		compile(t, f)
	})
	t.Run("values of 250 KiB", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		loopWorktrees(t, f, work, 1000, func(i int) string {
			if i%maxHooksValues != maxHooksValues-1 {
				return "decoy" + strconv.Itoa(i)
			}
			return loop(125<<10 - i)
		})
		compile(t, f)
	})
	t.Run("values deep in real directories", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		// Each worktree's d links to work/deep/d, so "d/d/.../d" from any worktree is a real directory as
		// deep as the value is long.
		const levels = 1500
		deepChain(t, filepath.Join(work, "deep"), levels)
		deepValue := func(i int) string { return strings.TrimSuffix(strings.Repeat("d/", levels-i), "/") }
		loopWorktrees(t, f, work, linkedWorktrees, deepValue)
		for i := 0; i < linkedWorktrees; i++ {
			if err := os.Symlink("../deep/d", filepath.Join(work, "r"+strconv.Itoa(i), "d")); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Lstat(filepath.Join(work, "r0", deepValue(0))); err != nil {
			t.Fatalf("the plant's deepest value must name a directory that exists: %v", err)
		}
		// Every worktree's value leads there, and the row is spelled by the worktree made first (placeOrder). Those made in
		// one tick of the clock are ordered by inode number, which the file system need not hand out in order.
		want := filepath.Join(work, "deep", deepValue(0))
		if !slices.ContainsFunc(ordinaryDenyWriteRows(compile(t, f)), func(r FSRule) bool { return r.Resolved == want }) {
			t.Errorf("a hooks directory that exists, however deep, is still in the set")
		}
	})
}

// deepChain makes dir/d/d/.../d, levels deep, one level at a time from a descriptor, since the whole path is
// near PATH_MAX, and returns the deepest directory's path.
func deepChain(t *testing.T, dir string, levels int) string {
	t.Helper()
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < levels; i++ {
		if err := unix.Mkdirat(dfd, "d", 0o755); err != nil {
			t.Fatalf("level %d: %v", i, err)
		}
		next, err := unix.Openat(dfd, "d", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		_ = unix.Close(dfd)
		if err != nil {
			t.Fatal(err)
		}
		dfd = next
	}
	_ = unix.Close(dfd)
	return dir + strings.Repeat("/d", levels)
}

// TestEnvScanPlantedLinks is the cost of resolving what R6's .env scan finds: each .env file becomes a
// deny_read entry resolved like any other (E8), and the scan finds them where the agent writes, so the
// agent chooses both how many there are and where each link leads. Resolved with filepath.EvalSymlinks, a
// thousand .env.<n> links into a directory 1500 levels deep cost about 50 ms each, near a minute of the
// next compile. compiler.resolve is now the kernel's walk, and every link is a deny_read entry governing where it
// leads: the scan's count decides what it covers, so every planted link is in the table however long the machine
// takes (the scan's guard is out of reach here). As many links as the scan resolves are planted (envScanMaxLinks);
// a thousand cost 26 s while each of the compile's walks from a path to the root cleaned the whole path at every
// step, and cost 1 s since those walks are linear (fsplan.Lineage).
func TestEnvScanPlantedLinks(t *testing.T) {
	t.Parallel()
	const planted = envScanMaxLinks
	f := newFixture(t)
	deep := deepChain(t, filepath.Join(f.root, "deep"), 1500)
	for i := 0; i < planted; i++ {
		if err := os.Symlink(deep, filepath.Join(f.project, ".env."+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"))
	t.Logf("compiled in %s", time.Since(start))
	n := 0
	for _, r := range rt.FS {
		if r.Kind == FSDenyRead && strings.HasPrefix(filepath.Base(r.Path), ".env.") && r.Resolved == deep {
			n++
		}
	}
	if n != planted {
		t.Errorf("%d of the %d planted .env links are deny_read entries resolved to where they lead\n%s", n, planted, render(ds))
	}
}

// TestDenyWriteCutSearchStillWarns is R20's one output kept when a limit cuts the search: the unenforced
// warning, per write entry, was written only when the entry had something in the set, so 4200 directories
// planted beside a real repository (plain mkdirs, past the 4096 directories one search examines) left the
// set empty and compile silent, the repository's hooks and config unnamed and no word of the cut. The entry
// must now be named with the cut, and a repository past the depth limit likewise; a tree that ends at the
// depth limit leaves nothing unsearched and warns nothing.
func TestDenyWriteCutSearchStillWarns(t *testing.T) {
	t.Parallel()
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"
	warned := func(ds []Diagnostic, why string) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeUnenforced && strings.Contains(d.Message, `fs.write "src/"`) && strings.Contains(d.Message, why) &&
				strings.Contains(d.Message, "may be writable by the agent without being named")
		})
	}

	f := newFixture(t)
	src := filepath.Join(f.project, "src")
	gitRepo(t, f, filepath.Join(src, "team", "real"))
	rt, _ := f.compile(f.load(contract))
	if !slices.Contains(denyWritePaths(rt), filepath.Join(src, "team", "real", ".git", "hooks")) {
		t.Fatalf("before the plant the repository is found: %v", denyWritePaths(rt))
	}
	for i := 0; i < 4200; i++ {
		if err := os.Mkdir(filepath.Join(src, "j"+strconv.Itoa(i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rt, ds := f.compile(f.load(contract))
	if len(presentDenyWriteRows(rt)) != 0 {
		t.Fatalf("the plant is past the budget, so the repository is not reached: %v", denyWritePaths(rt))
	}
	if !warned(ds, "ran out of its budget") {
		t.Errorf("an entry whose search the budget cut must say so with nothing in its set:\n%s", render(ds))
	}

	g := newFixture(t)
	src = filepath.Join(g.project, "src")
	gitRepo(t, g, filepath.Join(src, "a", "b", "c", "d", "real"))
	if _, ds := g.compile(g.load(contract)); !warned(ds, "stops at 4 levels") {
		t.Errorf("a repository past the depth limit must leave a warning naming the limit:\n%s", render(ds))
	}

	h := newFixture(t)
	src = filepath.Join(h.project, "src")
	if err := os.MkdirAll(filepath.Join(src, "a", "b", "c", "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.file(filepath.Join(src, "a", "b", "c", "d", "file"), "", 0o644)
	if _, ds := h.compile(h.load(contract)); strings.Contains(render(ds), "deny_write") {
		t.Errorf("a tree that ends at the depth limit leaves nothing unsearched:\n%s", render(ds))
	}
}

// TestEnvScanBounded is I6 for the built-in .env scan (R6's list, SEMANTICS §1): the project root is
// usually where the agent writes, and filepath.WalkDir read every entry of each directory, sorted, before
// its bound on entries was checked, so one directory of cheap hard links was listed in full, whatever its
// size. The scan now reads at most envScanMaxEntries entries in all, and says when it left entries unread,
// since a .env among them is then not in the list.
func TestEnvScanBounded(t *testing.T) {
	f := newFixture(t)
	wide := filepath.Join(f.project, "wide")
	if err := os.Mkdir(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	// Hard links cost no inode each on a disk file system; a new file every 50000 names stays under ext4's
	// 65000 links to one inode. tmpfs charges each link to its inode limit, which a small one runs out of.
	const planted = 3 * envScanMaxEntries
	var one string
	for i := 0; i < planted; i++ {
		name := filepath.Join(wide, strconv.Itoa(i))
		if i%50000 == 0 {
			one = name
			f.file(one, "", 0o644)
			continue
		}
		if err := os.Link(one, name); errors.Is(err, syscall.ENOSPC) {
			t.Skipf("the file system under the test's temp dir holds no %d names: %v", planted, err)
		} else if err != nil {
			t.Fatal(err)
		}
	}
	var envs []string
	var cut bool
	allocs := testing.AllocsPerRun(1, func() {
		found := envFiles(nil, []string{f.project}, scanGuard{}, nil)
		envs, cut = found.files, found.cut
	})
	t.Logf("%.0f allocations", allocs)
	if !cut {
		t.Error("a scan that left entries unread must say so")
	}
	// Each directory entry read costs allocations, about three for the bounded listing, so reading all 150000
	// costs several hundred thousand; the bounded scan reads at most envScanMaxEntries, a third of them.
	if allocs > 5*envScanMaxEntries {
		t.Errorf("the scan made %.0f allocations, as a scan that read all %d entries does", allocs, planted)
	}
	_ = envs
	_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"))
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeUnenforced && strings.Contains(d.Message, ".env files under "+f.project) && strings.Contains(d.Message, "left more unread")
	}) {
		t.Errorf("compile must say the .env scan was cut:\n%s", render(ds))
	}
	// Without the plant the scan reads everything and says nothing.
	g := newFixture(t)
	found := envFiles(nil, []string{g.project}, scanGuard{}, nil)
	envs, cut = found.files, found.cut
	if cut || !slices.Equal(envs, []string{filepath.Join(g.project, ".env")}) {
		t.Errorf("envFiles = %v, cut %v; want the project's .env alone, uncut", envs, cut)
	}
}

// TestDenyWriteWholeCompileBudget pins the budget the write entries share: each entry's search has a budget
// of its own, and a contract of many write entries (E24) each over a tree the agent filled cost compile that
// many budgets. Four entries of 4100 planted directories spend four entries' worth of directories examined;
// the fifth entry's search then finds no budget left, says so, and does not reach the repository beneath it.
func TestDenyWriteWholeCompileBudget(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var yaml strings.Builder
	yaml.WriteString("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [")
	for e := 1; e <= maxSearchWhole; e++ {
		dir := filepath.Join(f.project, "e"+strconv.Itoa(e))
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < maxSearchDirs+4; i++ {
			if err := os.Mkdir(filepath.Join(dir, "j"+strconv.Itoa(i)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		yaml.WriteString("\"e" + strconv.Itoa(e) + "/\", ")
	}
	last := "e" + strconv.Itoa(maxSearchWhole+1)
	gitRepo(t, f, filepath.Join(f.project, last, "sub", "real"))
	yaml.WriteString("\"" + last + "/\"]\n")
	// This pins the shared operation budget, and the fixture's compile has the search's guard out of reach: how long
	// the 16,000 directories take to examine is the machine's speed, and the count is what this test asks for. The
	// guard has its own test (TestAScanOutOfTimeRefusesTheCompile).
	c := f.load(yaml.String())
	start := time.Now()
	rt, ds := f.compile(c)
	t.Logf("compiled in %s", time.Since(start))
	if slices.Contains(denyWritePaths(rt), filepath.Join(f.project, last, "sub", "real", ".git", "hooks")) {
		t.Errorf("the last entry's search ran within a budget the compile had spent: %v", denyWritePaths(rt))
	}
	// It says which budget: its own is untouched, so the warning must not say it ran out.
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeUnenforced && strings.Contains(d.Message, `fs.write "`+last+`/"`) &&
			strings.Contains(d.Message, "ran out of the budget all write entries share") && !strings.Contains(d.Message, "ran out of its budget")
	}) {
		t.Errorf("the last entry must say the shared budget ran out, and only that:\n%s", render(ds))
	}
}

// cutBy reports whether ds hold an unenforced warning about the write entry declared as entry that says
// why, the text limitNote or undone gives.
func cutBy(ds []Diagnostic, entry, why string) bool {
	return slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeUnenforced && strings.Contains(d.Message, `fs.write "`+entry+`"`) && strings.Contains(d.Message, why) &&
			strings.Contains(d.Message, "may be writable by the agent without being named")
	})
}

// TestDenyWriteSearchOutOfTime is what R20's search does when its clock ends. Its budget counts probes, and the
// kernel's walk of one path follows up to 40 links of up to 4095 bytes each, so each core.hooksPath value naming a
// path through a chain of 39 links 1980 directories deep made one probe about 10 ms, and 16 such values probed from
// each of a thousand planted worktrees took compile two minutes, within the budget. The search runs under the scans'
// guard, one clock for all the write entries: when it ends the compile is refused, at the write entry the search was
// in and once, and no entry's set is given short. (Until 2026-12-18 a limit of 2 s an entry and 4 s for all of them
// cut the search, and the compile went on with a warning and the targets it had reached.)
func TestDenyWriteSearchOutOfTime(t *testing.T) {
	f := newFixture(t)
	for _, e := range []string{"e1", "e2", "e3"} {
		gitRepo(t, f, filepath.Join(f.project, e))
	}
	c := f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"e1/\", \"e2/\", \"e3/\"]\n")
	rt, ds, err := Compile(c, f.machine, f.opts(guardOver)...)
	if err == nil || rt != nil {
		t.Fatalf("a search out of time gave a table (%v) and the error %v: want no table and a refusal\n%s", rt != nil, err, render(ds))
	}
	var said []string
	for _, d := range ds {
		if strings.Contains(d.Message, "the built-in deny_write search") && strings.Contains(d.Message, "time limit") {
			if !d.IsError() {
				t.Errorf("a search out of time is said in a warning, as a set cut short: %s", d.Message)
			}
			said = append(said, d.Message)
		}
	}
	if len(said) != 1 || !strings.Contains(said[0], `fs.write "e1/"`) {
		t.Errorf("the refusal is said once, at the entry the search was in when its time ended (e1/): %q", said)
	}
}

// TestDenyWriteFixedTargetsFirst is R20's order within a write entry's budget: the targets whose number is fixed
// whatever the agent plants are probed before the walks it can make as long as it likes, so a plant that spends the
// entry's budget in a walk does not drop them. A repository's own core.hooksPath directory was probed only after the
// walk of its .git/modules/, and the global config's for it after that, so directories planted there, past what one
// search examines, dropped src/.husky and src/.githooks; and the enclosing repository's core.hooksPath was taken up
// only after the walk beneath an entry that is not a repository, so directories planted beneath frontend/ dropped
// frontend/.husky, the target Husky's monorepo layout puts there, and left the set empty. Each must be named, with
// the cut still said. The cut is the count's (4096 directories examined), reached by plain directories: what the
// search covers does not depend on the clock.
func TestDenyWriteFixedTargetsFirst(t *testing.T) {
	t.Parallel()
	const cut = "the search for repositories and submodules beneath it ran out of its budget"
	plant := func(t *testing.T, dir string) {
		t.Helper()
		for i := 0; i < maxSearchDirs+100; i++ {
			if err := os.MkdirAll(filepath.Join(dir, "p"+strconv.Itoa(i)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("a repository's core.hooksPath before its submodules", func(t *testing.T) {
		f := newFixture(t)
		src := filepath.Join(f.project, "src")
		gitRepo(t, f, src)
		f.file(filepath.Join(src, ".git", "config"), "[core]\n\thooksPath = .husky\n", 0o644)
		f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = .githooks\n", 0o644)
		for _, d := range []string{".husky", ".githooks"} {
			if err := os.Mkdir(filepath.Join(src, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		plant(t, filepath.Join(src, ".git", "modules"))
		rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"))
		if !cutBy(ds, "src/", cut) {
			t.Fatalf("the plant must spend the entry's budget for this test to say anything:\n%s", render(ds))
		}
		for _, want := range []string{filepath.Join(src, ".husky"), filepath.Join(src, ".githooks"), filepath.Join(src, ".git", "hooks"), filepath.Join(src, ".git", "config")} {
			if !slices.Contains(denyWritePaths(rt), want) {
				t.Errorf("the repository's own %s must be named before its submodules are walked: %v", want, denyWritePaths(rt))
			}
		}
	})
	t.Run("the enclosing repository's core.hooksPath before the walk beneath the entry", func(t *testing.T) {
		f := newFixture(t)
		mono := filepath.Join(f.project, "mono")
		gitRepo(t, f, mono)
		f.file(filepath.Join(mono, ".git", "config"), "[core]\n\thooksPath = frontend/.husky/_\n", 0o644)
		front := filepath.Join(mono, "frontend")
		if err := os.MkdirAll(filepath.Join(front, ".husky", "_"), 0o755); err != nil {
			t.Fatal(err)
		}
		plant(t, front)
		rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"mono/frontend/\"]\n"))
		if !cutBy(ds, "mono/frontend/", cut) {
			t.Fatalf("the plant must spend the entry's budget for this test to say anything:\n%s", render(ds))
		}
		if !slices.Contains(denyWritePaths(rt), filepath.Join(front, ".husky")) {
			t.Errorf("the enclosing repository's hooks directory must be named before the walk beneath the entry: %v", denyWritePaths(rt))
		}
	})
}

// TestDenyWriteWalkCutByAnotherEntry pins that one write entry's limits do not
// become another's. The first entry reaches the second entry's git directory
// through a planted .git file. A cut walk must be cached for that first entry,
// then retried for the second entry, including the submodule's hooks.
// The exhausted budget is set directly. (The search's clock is one for all
// entries and refuses the compile, so no entry inherits or escapes it.)
func TestDenyWriteWalkCutByAnotherEntry(t *testing.T) {
	for _, limit := range []string{"budget"} {
		t.Run(limit, func(t *testing.T) {
			f := newFixture(t)
			e2 := filepath.Join(f.project, "e2")
			gitRepo(t, f, e2)
			gd := filepath.Join(e2, ".git")
			sub := filepath.Join(gd, "modules", "sub")
			plantGitDir(t, f, sub, func(i int) string { return "decoy" + strconv.Itoa(i) })
			e1 := filepath.Join(f.project, "e1", "a0")
			if err := os.MkdirAll(e1, 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(e1, ".git"), "gitdir: "+gd+"\n", 0o644)
			var probed []string
			s := &denySearch{probe: func(path, _, _ string, _, _ bool) int { probed = append(probed, path); return 0 }, known: map[fileID]*gitDirInfo{}, proc: true}
			first, second := &entrySearch{}, &entrySearch{}
			s.resume(first)
			dirs := s.gitDirs(e1)
			if !slices.Equal(dirs, []string{gd}) {
				t.Fatalf("planted gitdir not followed: %v", dirs)
			}
			infos := s.repoTargets(e1, dirs)
			if len(infos) != 1 || infos[0] == nil {
				t.Fatalf("missing shared directory info: %v", infos)
			}
			in := infos[0]
			want := cutBudget
			s.entry.entries = maxSearchEntries
			s.modules(gd, in)
			if in.cuts&want == 0 || !in.walked || in.walkedIn != first {
				t.Fatalf("first walk must be cut and cached: %+v", in)
			}
			if slices.Contains(probed, filepath.Join(sub, "hooks")) {
				t.Fatal("first entry walked beyond its limit")
			}
			s.modules(gd, in)
			if in.walkedIn != first || s.cuts&want == 0 {
				t.Fatal("same-entry retry lost its cut")
			}
			s.pause(first, false)
			s.resume(second)
			if again := s.info(gd); again != in {
				t.Fatal("second entry did not share the git directory cache")
			}
			s.modules(gd, in)
			s.pause(second, false)
			if !slices.Contains(probed, filepath.Join(sub, "hooks")) {
				t.Errorf("e2's submodule must be walked in e2's own budget: %v", probed)
			}
			if second.cuts != 0 || in.walkedIn != second {
				t.Errorf("e2 inherited e1's cut: cuts=%v info=%+v", second.cuts, in)
			}
		})
	}
}

// TestDenyWriteReadCutReadAgain pins the same for a git directory's configs: a read a limit cut left its
// core.hooksPath values unknown, and they stayed unknown for every write entry that reached the git directory
// later, which then named none of them and said nothing, since the cut was the first entry's. The next entry
// to reach it now reads them again.
func TestDenyWriteReadCutReadAgain(t *testing.T) {
	f := newFixture(t)
	gd := filepath.Join(f.project, "g")
	plantGitDir(t, f, gd, func(i int) string { return "/hooks" + strconv.Itoa(i) })
	s := &denySearch{probe: func(string, string, string, bool, bool) int { return 0 }, known: map[fileID]*gitDirInfo{}, proc: true}
	first, second := &entrySearch{}, &entrySearch{}
	s.resume(first)
	s.entry.bytes = maxSearchBytes - 16 // less than either config holds
	in := s.info(gd)
	if in == nil || !in.readCut || len(in.hooks) != 0 {
		t.Fatalf("a read the budget cut must be marked so: %+v", in)
	}
	s.pause(first, false)
	s.resume(second)
	again := s.info(gd)
	if again != in || again.readCut || len(again.hooks) != 2*maxHooksValues {
		t.Errorf("the next entry to reach the git directory must read its configs again: %+v", again)
	}
}

// TestDenyWriteUnreadableFiles is R20's other silent cut: a git config, config.worktree, .git file or
// commondir the search found but could not read was taken as saying nothing, so a core.hooksPath in it, or
// the git directory it names, left the set with no word said. An agent makes one unreadable while the next
// compile runs (a write lease it holds through an O_RDONLY open, which the supervisor allows, as root too) or
// before it (chmod 000, which no tier's supervisor is notified of), and restores it after. The warning must
// now name the file and why, in a warning of the entry's own (a .git file it could not read stays in the set
// itself, since git reads it again once it can). A directory
// its owner made unsearchable hides the repositories beneath it the same way, and is named the same way; and
// without /proc, through which every probe and read goes, every entry says the search resolved nothing.
func TestDenyWriteUnreadableFiles(t *testing.T) {
	// A file of the user's own the agent made unreadable refuses the compile (refused, TestOwnPlaceListedOrReadRefuses);
	// another account's is a note the entry's warning names (others).
	unreadable := []struct {
		name, why string
		make      func(t *testing.T, p string) bool
		refused   func(ds []Diagnostic, p string) bool
	}{
		{"chmod 000", "permission denied", func(t *testing.T, p string) bool {
			if os.Geteuid() == 0 {
				t.Log("root reads a file of mode 000, that row is skipped")
				return false
			}
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
			return true
		}, func(ds []Diagnostic, p string) bool { return ownPlaceRefusal(ds, p, "chmod u+r") != nil }},
		{"a write lease held", "a lease or a lock is held on it", func(t *testing.T, p string) bool {
			return leaseOn(t, p)
		}, func(ds []Diagnostic, p string) bool { return refusedNaming(ds, p, "compile again") }},
	}
	others := asAnotherAccount
	refusedFor := func(t *testing.T, f *fixture, contract, p string, refused func([]Diagnostic, string) bool) {
		t.Helper()
		if rt, ds, err := Compile(f.load(contract), f.machine, f.opts()...); err == nil || rt != nil || !refused(ds, p) {
			t.Fatalf("a file of this user's that could not be read, %s, compiled (error %v), or was refused without naming it:\n%s", p, err, render(ds))
		}
	}
	for _, u := range unreadable {
		t.Run("config, "+u.name, func(t *testing.T) {
			f := newFixture(t)
			src := filepath.Join(f.project, "src")
			gitRepo(t, f, src)
			config := filepath.Join(src, ".git", "config")
			f.file(config, "[core]\n\thooksPath = .husky\n", 0o644)
			if err := os.Mkdir(filepath.Join(src, ".husky"), 0o755); err != nil {
				t.Fatal(err)
			}
			const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"
			if rt, _ := f.compile(f.load(contract)); !slices.Contains(denyWritePaths(rt), filepath.Join(src, ".husky")) {
				t.Fatalf("before the plant the hooks path is named: %v", denyWritePaths(rt))
			}
			if !u.make(t, config) {
				t.SkipNow()
			}
			refusedFor(t, f, contract, config, u.refused)
			others(t)
			rt, ds := f.compile(f.load(contract))
			if slices.Contains(denyWritePaths(rt), filepath.Join(src, ".husky")) {
				t.Fatalf("the config was read after all: %v", denyWritePaths(rt))
			}
			if !cutBy(ds, "src/", "it could not read "+config+" ("+u.why+")") {
				t.Errorf("the entry's warning must name the config it could not read, and why:\n%s", render(ds))
			}
		})
		t.Run(".git file, "+u.name+", nothing it names in the set", func(t *testing.T) {
			f := newFixture(t)
			gd := filepath.Join(f.project, "gd")
			for _, d := range []string{"objects", "refs"} {
				if err := os.MkdirAll(filepath.Join(gd, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
			f.file(filepath.Join(gd, "config"), "[core]\n\thooksPath = .husky\n", 0o644)
			wt := filepath.Join(f.project, "wt")
			if err := os.MkdirAll(filepath.Join(wt, ".husky"), 0o755); err != nil {
				t.Fatal(err)
			}
			dotgit := filepath.Join(wt, ".git")
			f.file(dotgit, "gitdir: ../gd\n", 0o644)
			const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"wt/\"]\n"
			if rt, _ := f.compile(f.load(contract)); !slices.Equal(denyWritePaths(rt), []string{dotgit, filepath.Join(wt, ".husky")}) {
				t.Fatalf("before the plant the .git file and the linked worktree's hooks path are the set: %v", denyWritePaths(rt))
			}
			if !u.make(t, dotgit) {
				t.SkipNow()
			}
			refusedFor(t, f, contract, dotgit, u.refused)
			others(t)
			// The .git file stays held, read or not: git reads it again once it can.
			rt, ds := f.compile(f.load(contract))
			if got := denyWritePaths(rt); !slices.Equal(got, []string{dotgit}) {
				t.Fatalf("the .git file was read after all, or is no longer held: %v", got)
			}
			if !cutBy(ds, "wt/", "it could not read "+dotgit+" ("+u.why+")") {
				t.Errorf("the entry must still name the .git file it could not read:\n%s", render(ds))
			}
		})
	}
	t.Run("a directory above a repository, chmod 000", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root lists a directory of mode 000")
		}
		f := newFixture(t)
		src := filepath.Join(f.project, "src")
		team := filepath.Join(src, "team")
		gitRepo(t, f, filepath.Join(team, "real"))
		const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"
		if rt, _ := f.compile(f.load(contract)); !slices.Contains(denyWritePaths(rt), filepath.Join(team, "real", ".git", "hooks")) {
			t.Fatalf("before the plant the repository is found: %v", denyWritePaths(rt))
		}
		if err := os.Chmod(team, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(team, 0o755) })
		// The folder is this user's own: only its owner can make it searchable again, so the compile is refused
		// (TestLockedFolderRefuses).
		if rt, ds, err := Compile(f.load(contract), f.machine, f.opts()...); err == nil || rt != nil || lockedRefusal(ds, team) == nil {
			t.Fatalf("a folder of this user's that may not be searched compiled (error %v):\n%s", err, render(ds))
		}
		// Another account's, which this user can neither list nor search: nothing beneath it is reachable to the agent,
		// so it is no note, and only a root-tier prediction hears of it (TestRootCutDenyWriteSearch).
		others(t)
		rt, ds := f.compile(f.load(contract))
		if len(presentDenyWriteRows(rt)) != 0 {
			t.Fatalf("the directory was searched after all: %v", denyWritePaths(rt))
		}
		if slices.ContainsFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "could not read "+team) }) {
			t.Errorf("another account's folder this user may not search is no note:\n%s", render(ds))
		}
		// One this user may search but not list: a repository beneath it is still reached by its name, so the entry's
		// warning names it.
		if err := os.Chmod(team, 0o100); err != nil {
			t.Fatal(err)
		}
		rt, ds = f.compile(f.load(contract))
		if len(presentDenyWriteRows(rt)) != 0 {
			t.Fatalf("the directory was listed after all: %v", denyWritePaths(rt))
		}
		if !cutBy(ds, "src/", "it could not read "+team+" (another account's directory it may search but not list: names inside it are still reachable by name)") {
			t.Errorf("the entry must name the directory it could not list:\n%s", render(ds))
		}
	})
	t.Run("no /proc", func(t *testing.T) {
		f := newFixture(t)
		src := filepath.Join(f.project, "src")
		gitRepo(t, f, src)
		saved := procSelfFD
		procSelfFD = filepath.Join(f.root, "no-proc", "self", "fd") + "/"
		t.Cleanup(func() { procSelfFD = saved })
		rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"))
		if len(presentDenyWriteRows(rt)) != 0 {
			t.Fatalf("without /proc nothing is resolved, so nothing is in the set: %v", denyWritePaths(rt))
		}
		if !cutBy(ds, "src/", "/proc is not mounted") {
			t.Errorf("the entry must say the search resolved nothing without /proc:\n%s", render(ds))
		}
	})
}

// TestDataFSList pins the file systems R8's and R20's reads take as data, which decides whether a run starts
// at all: a binary on a file system missing from the list fails the run at Prepare (exit 125). The HPC,
// container and embedded file systems below were missing, so a command on a Lustre or GPFS home, or in an
// aufs or shiftfs container root, could not run. The kernel's own interfaces stay off the list.
func TestDataFSList(t *testing.T) {
	for name, magic := range map[string]uint32{
		"Lustre": 0x0bd00bd0, "GPFS": 0x47504653, "BeeGFS": 0x19830326, "aufs": 0x61756673, "shiftfs": 0x6a656a62,
		"UBIFS": 0x24051905, "JFFS2": 0x72b6, "HFS": 0x4244, "UFS": 0x00011954, "VxFS": 0xa501fcf5, "romfs": 0x7275,
		"hostfs": 0x00c0ffee, "PanFS": 0xaad7aaea, "OrangeFS": 0x20030528, "ext4": 0xef53, "NFS": 0x6969, "FUSE": 0x65735546,
	} {
		if !dataFS[magic] {
			t.Errorf("%s (0x%x) is not read as data", name, magic)
		}
	}
	for name, magic := range map[string]uint32{
		"procfs": 0x9fa0, "sysfs": 0x62656572, "debugfs": 0x64626720, "tracefs": 0x74726163, "securityfs": 0x73636673,
		"configfs": 0x62656570, "cgroup2": 0x63677270, "bpffs": 0xcafe4a11, "efivarfs": 0xde5e81e4, "pstore": 0x6165676c,
		"mqueue": 0x19800202, "rpc_pipefs": 0x67596969, "functionfs": 0xa647361, "xenfs": 0xabba1974, "devpts": 0x1cd1,
	} {
		if dataFS[magic] {
			t.Errorf("%s (0x%x), a kernel interface, is read as data", name, magic)
		}
	}
}

// TestExecSetuidUnreadableSaysWhy: a setuid program that may be started but not read (NixOS's /run/wrappers/bin/sudo is
// -r-s--x--x root) gave only "make it a readable regular file" at rules check; the run said why. Both say it now
// (round ten, C12). The file here is the same shape owned by the test's user, whose own read bit is off.
func TestExecSetuidUnreadableSaysWhy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with no read bit")
	}
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	sudo := filepath.Join(work, "sudo")
	if err := os.WriteFile(sudo, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sudo, 0o111|fs.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"./work/sudo\"]\nexec:\n  allow: [\"./work/sudo\"]\nfs:\n  write: [\"work/\"]\n"))
	want := sudo + " is a setuid program, which you may start but not read"
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeSetuidUnreadable && strings.Contains(d.Message, want) }) {
		t.Errorf("want a setuid-unreadable warning that says %q:\n%s", want, render(ds))
	}
}
