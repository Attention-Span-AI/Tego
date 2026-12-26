// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The helper slots kept for a person's checks (ADR 0144, amendment 2026-12-19) are pathname unix sockets in
// /run/user/<euid>/tego/slots. Binding one creates its file, and no enforcing run may create anything there: compile
// keeps every write entry off tego's runtime directory (R10), so the kernel refuses a run's bind at every tier, on its
// own copy of the path. A run's change of the mode of the folders or of the files in them is refused too
// (builtin.tego_surface), but where no decision plane decides that refusal is the supervisor's, made on the name the
// run passed, and best effort (SEMANTICS §1). So each use gives the folders 0700 again (keptSlotFolder), a socket's
// file whose owner may not write it gets 0600 again (keptAnswer), and a kept slot that still fails is taken by its
// abstract name, as where there is no folder (reserveHelperWith). A socket file stays when its holder ends: the worker
// removes its own name as it ends (releaseKeptSlot), and a check that finds a name nobody listens on replaces it under
// the folder's lock (takeStaleSlot), which needs write access to the folder, so only the person's own processes can.

// keptSlotRoot holds the per-uid folders the kept slots live under: logind's runtime directories. OwnHelperPool points
// it at a folder of the test binary's own; a binary built with -tags tegotesthooks takes it from EnvTestKeptSlots.
var keptSlotRoot = config.LogindRuntimeRoot

// EnvTestKeptSlots names the folder a binary built with -tags tegotesthooks keeps the kept slots' per-uid folders in,
// in place of logind's /run/user (keptslots_testhook.go). Unset, such a binary has no kept slots' folder and takes the
// kept slots by their abstract names, so a test that starts it never writes the developer's /run/user/<uid>/tego.
const EnvTestKeptSlots = "TEGO_TEST_KEPT_SLOTS"

// maxSocketPath is the longest pathname a socket's name holds (sun_path less its NUL), and keptNameRoom what the
// folder's longest name adds to its parent's: "/", the folder's own name's "/" and ".lock.<pid>.<base-36 nanoseconds>"
// (lockKept).
const (
	maxSocketPath = 107
	keptNameRoom  = 2 + len(".lock.4194304.") + 13
)

// keptRootPrefix begins the name of each folder ownKeptSlotRoot makes, with the pid of the process it is for after it.
const keptRootPrefix = "tego-kept-"

// ownKeptSlotRoot is a folder of this process's own for the kept slots, with the euid's folder in it, as logind makes
// one: beneath the temporary directory when its slot names fit a socket's name, else beneath /tmp. "" when none can be
// made: the test binary's checks then take the kept slots by their abstract names. A test binary has no last word to
// remove its folder with (OwnHelperPool is called from init functions and TestMain alike), so each removes those of the
// test binaries that have ended (sweepKeptSlotRoots).
func ownKeptSlotRoot() string {
	base := os.TempDir()
	if len(base)+len("/"+keptRootPrefix+"4194304-4294967295/4294967295/tego/slots-12345678")+keptNameRoom > maxSocketPath {
		base = "/tmp"
	}
	sweepKeptSlotRoots(base)
	root, err := os.MkdirTemp(base, keptRootPrefix+strconv.Itoa(os.Getpid())+"-")
	if err != nil {
		return ""
	}
	if err := os.Mkdir(filepath.Join(root, strconv.Itoa(os.Geteuid())), 0o700); err != nil {
		return ""
	}
	return root
}

// sweepKeptSlotRoots removes the folders ownKeptSlotRoot made in base for processes that have ended: a directory of
// this euid's whose name holds the pid of no process. A pid in use again keeps its folder until that process ends too.
func sweepKeptSlotRoots(base string) {
	ents, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range ents {
		rest, ok := strings.CutPrefix(e.Name(), keptRootPrefix)
		pidText, _, cut := strings.Cut(rest, "-")
		pid, err := strconv.Atoi(pidText)
		if !ok || !cut || err != nil || pid <= 0 || pid == os.Getpid() || !errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
			continue
		}
		path := filepath.Join(base, e.Name())
		var st unix.Stat_t
		if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Geteuid() {
			continue
		}
		if os.RemoveAll(path) != nil {
			// A folder left at a mode its owner cannot list (a test of the modes that failed): each folder gets its
			// owner's access before it is read, then all goes. Best effort: what is left is the next binary's to try.
			_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, _ error) error {
				if d != nil && d.IsDir() {
					_ = os.Chmod(p, 0o700)
				}
				return nil
			})
			_ = os.RemoveAll(path)
		}
	}
}

// keptSlotFolder opens the folder of euid's kept slots, making the two folders Tego owns beneath logind's runtime
// directory of euid, and returns its path and an O_PATH descriptor of it. Each step is taken on the descriptor of the
// folder above it, and each folder is checked on its own descriptor: a directory of euid's, never a link. A folder of
// Tego's whose mode was changed gets 0700 again before it is used (ownedFolder). Without a runtime directory of euid's
// own (a session logind did not make, root's under plain sudo) there is no folder: a person's check then takes the kept
// slots by their abstract names.
func keptSlotFolder(euid uint32) (string, *sys.FD, error) {
	if keptSlotRoot == "" {
		return "", nil, errors.New("this program has no folder for them")
	}
	base := filepath.Join(keptSlotRoot, strconv.FormatUint(uint64(euid), 10))
	name := agent.KeptHelperFolder
	if helperReservationPool != agent.HelperSlotPool {
		// A test's pool has its own kept slots too, beside the others' (OwnHelperPool).
		sum := sha256.Sum256([]byte(helperReservationPool))
		name += fmt.Sprintf("-%x", sum[:4])
	}
	tego := filepath.Join(base, agent.RuntimeDirName)
	folder := filepath.Join(tego, name)
	if len(tego)+len(name)+keptNameRoom > maxSocketPath {
		return "", nil, fmt.Errorf("%s is too long for a socket's name", folder)
	}
	parent, err := sys.Own(unix.Open(base, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0))
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", base, err)
	}
	defer func() { _ = parent.Close() }()
	if _, err := ownedFolder(parent, base, euid); err != nil {
		return "", nil, err // logind's folder: never changed here
	}
	mid, err := keptSubfolder(parent, tego, agent.RuntimeDirName, euid)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = mid.Close() }()
	dir, err := keptSubfolder(mid, folder, name, euid)
	if err != nil {
		return "", nil, err
	}
	// The binds and connects name the folder by its path: the path must lead to the folder this descriptor holds.
	var held, at unix.Stat_t
	if err := dir.Fstat(&held); err != nil || unix.Lstat(folder, &at) != nil || held.Dev != at.Dev || held.Ino != at.Ino {
		_ = dir.Close()
		return "", nil, fmt.Errorf("%s is no longer the folder Tego opened", folder)
	}
	return folder, dir, nil
}

// keptSubfolder makes name in the folder parent unless it is there, and opens it (path is its full name, for errors).
// A mode other than 0700 is put back to 0700: a run may have changed it where its refusal is best effort (no decision
// plane), and 0700 also empties an access list's mask, so no entry of one grants anything. The change goes by name
// from the parent's descriptor, since an O_PATH descriptor takes no fchmod; only a process that may create in the
// parent could put another file at that name meanwhile, never a run, and the held descriptor must show the new mode
// after it.
func keptSubfolder(parent *sys.FD, path, name string, euid uint32) (*sys.FD, error) {
	if err := parent.Borrow(func(n int) error { return unix.Mkdirat(n, name, 0o700) }); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("make %s: %w", path, err)
	}
	dir, err := parent.Openat(name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	perm, err := ownedFolder(dir, path, euid)
	if err == nil && perm != 0o700 {
		err = parent.Borrow(func(n int) error { return unix.Fchmodat(n, name, 0o700, 0) })
		if err == nil {
			perm, err = ownedFolder(dir, path, euid)
		}
		if err == nil && perm != 0o700 {
			err = fmt.Errorf("%s did not take mode 0700", path)
		}
		if err != nil {
			err = fmt.Errorf("give %s mode 0700 again: %w", path, err)
		}
	}
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// ownedFolder refuses dir (at path) unless it is a directory of euid's, and answers its permission bits.
func ownedFolder(dir *sys.FD, path string, euid uint32) (uint32, error) {
	var st unix.Stat_t
	if err := dir.Fstat(&st); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid {
		return 0, fmt.Errorf("%s is not a folder of uid %d", path, euid)
	}
	return st.Mode & 0o7777, nil
}

// keptFolder is one request's hold on the kept slots' folder: open while it can be used, and why it could not be when
// it was not.
type keptFolder struct {
	path string
	dir  *sys.FD
	why  error
}

// open opens the folder of euid's kept slots, unless it is open.
func (k *keptFolder) open(euid uint32) {
	if k.dir == nil {
		k.path, k.dir, k.why = keptSlotFolder(euid)
	}
}

// fail closes the folder after a kept slot in it answered err: the request takes the kept slots by their abstract
// names until it looks at the folder again.
func (k *keptFolder) fail(err error) {
	k.why = err
	k.close()
}

func (k *keptFolder) close() {
	if k.dir != nil {
		_ = k.dir.Close()
		k.dir = nil
	}
}

// reserveKept takes kept slot slot in folder (dir its descriptor), or answers EADDRINUSE when a live socket holds it.
func reserveKept(listen func(string, *net.UnixAddr) (*net.UnixConn, error), folder string, dir *sys.FD, slot int) (*net.UnixConn, error) {
	name := strconv.Itoa(slot)
	path := filepath.Join(folder, name)
	conn, err := listen("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if !errors.Is(err, unix.EADDRINUSE) {
		return conn, err
	}
	if !errors.Is(keptAnswer(folder, dir, name), unix.ECONNREFUSED) {
		return nil, unix.EADDRINUSE // held, or its holder removed the name just now: the next look binds it
	}
	return takeStaleSlot(listen, folder, dir, name)
}

// keptLockName is the folder's lock: a pathname socket, so that only a process that may write the folder can take it,
// and a run cannot (a lock file it can read could be held through a read descriptor).
const keptLockName = "lock"

// takeStaleSlot replaces a slot's file that no socket listens on, under the folder's lock: it looks again, removes the
// file and binds the slot's name. A check that binds the free name first has the slot. With the lock taken by another
// check, this slot counts as taken for now.
func takeStaleSlot(listen func(string, *net.UnixAddr) (*net.UnixConn, error), folder string, dir *sys.FD, name string) (*net.UnixConn, error) {
	unlock, err := lockKept(listen, folder, dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if keptHeld(keptAnswer(folder, dir, name)) {
		return nil, unix.EADDRINUSE
	}
	if err := unlinkIn(dir, name); err != nil && !errors.Is(err, unix.ENOENT) {
		return nil, fmt.Errorf("remove a kept helper slot's stale name: %w", err)
	}
	return listen("unixgram", &net.UnixAddr{Name: filepath.Join(folder, name), Net: "unixgram"})
}

// lockKept takes the folder's lock, or answers EADDRINUSE while another check holds it. A lock nobody listens on is one
// whose holder ended while holding it: it is moved away under a name of this process's own, and removed if what moved
// is not live; a live lock, bound by another check between the look and the move, gets its name back. The returned
// function releases the lock: its name is removed while the socket still holds it, then the socket is closed.
func lockKept(listen func(string, *net.UnixAddr) (*net.UnixConn, error), folder string, dir *sys.FD) (func(), error) {
	path := filepath.Join(folder, keptLockName)
	lock, err := listen("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if errors.Is(err, unix.EADDRINUSE) && errors.Is(keptAnswer(folder, dir, keptLockName), unix.ECONNREFUSED) {
		moved := fmt.Sprintf(".%s.%d.%s", keptLockName, os.Getpid(), strconv.FormatInt(time.Now().UnixNano(), 36))
		if renameIn(dir, keptLockName, moved) != nil {
			return nil, unix.EADDRINUSE
		}
		if keptHeld(keptAnswer(folder, dir, moved)) {
			_ = renameIn(dir, moved, keptLockName) // a lock bound meanwhile has the name again first: then this one waits
			return nil, unix.EADDRINUSE
		}
		_ = unlinkIn(dir, moved) // a stale file left is the next taker's
		lock, err = listen("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	}
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	ino := uint64(0)
	if dir.Fstatat(keptLockName, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
		ino = st.Ino
	}
	return func() {
		if dir.Fstatat(keptLockName, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Ino == ino {
			_ = unlinkIn(dir, keptLockName)
		}
		closeReservation(lock)
	}, nil
}

// unlinkIn removes name from the folder dir.
func unlinkIn(dir *sys.FD, name string) error {
	return dir.Borrow(func(n int) error { return unix.Unlinkat(n, name, 0) })
}

// renameIn moves from to to in the folder dir, never over a name that is there.
func renameIn(dir *sys.FD, from, to string) error {
	return dir.Borrow(func(n int) error { return unix.Renameat2(n, from, n, to, unix.RENAME_NOREPLACE) })
}

// keptAnswer is what a datagram connect to name in the folder (dir its descriptor) answers: success or EPERM while a
// socket listens, ECONNREFUSED for a file nobody listens on, ENOENT for a name that is gone. A connect needs write access
// to the socket's file, so a file whose mode was changed answers EACCES whatever it is: it gets 0600 again, through
// the folder's descriptor, and is asked once more.
func keptAnswer(folder string, dir *sys.FD, name string) error {
	path := filepath.Join(folder, name)
	err := keptConnect(path)
	if errors.Is(err, unix.EACCES) && dir.Borrow(func(n int) error { return unix.Fchmodat(n, name, 0o600, 0) }) == nil {
		err = keptConnect(path)
	}
	return err
}

// keptHeld says whether a socket holds a name, by keptAnswer's answer: a file nobody listens on is refused and a
// missing one is not there; any other answer counts as held.
func keptHeld(answer error) bool {
	return !errors.Is(answer, unix.ECONNREFUSED) && !errors.Is(answer, unix.ENOENT)
}

// keptConnect is a datagram connect to path from a socket of its own, which it closes.
func keptConnect(path string) error {
	s, err := sys.Own(unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0))
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return s.ConnectUnix(path)
}

// releaseKeptSlot removes address, the name the worker's reservation is bound to, when it is a kept slot's and still
// the reservation's, so the next check binds the name directly: a worker calls it as it ends, while it still holds the
// slot. recv reads one datagram that waits on the reservation, never waiting. A name another socket holds now (one
// that found this reservation's name gone and bound it) is left to that socket. An abstract name is left alone: it
// goes with the socket.
func releaseKeptSlot(address string, recv func([]byte) (int, error)) {
	if !filepath.IsAbs(address) {
		return
	}
	if _, err := strconv.ParseUint(filepath.Base(address), 10, 16); err == nil && heldByReservation(address, recv) {
		_ = unix.Unlink(address)
	}
}

// heldByReservation sends a datagram of its own to address and looks for it on the reservation (recv): only the socket
// that holds the name receives it. Datagrams that waited there before it are read past, up to a bound.
func heldByReservation(address string, recv func([]byte) (int, error)) bool {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return false
	}
	s, err := sys.Own(unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0))
	if err != nil {
		return false
	}
	defer func() { _ = s.Close() }()
	if s.Borrow(func(n int) error {
		return unix.Sendto(n, token, unix.MSG_DONTWAIT, &unix.SockaddrUnix{Name: address})
	}) != nil {
		return false
	}
	buf := make([]byte, len(token)+1)
	for range 64 {
		n, err := recv(buf)
		if err != nil {
			return false
		}
		if bytes.Equal(buf[:n], token) {
			return true
		}
	}
	return false
}

// UnusedKeptSlots reports whether dir, a kept slots' folder, holds only names no socket listens on: what checks leave
// when their holders end without removing them (tego uninstall removes such a folder). False for a link, a folder of
// another uid's, a file of any other kind, or a name a socket holds: removing the folder then could take a slot from
// a check that is running.
func UnusedKeptSlots(dir string) bool {
	_, ok := unusedKeptSlots(dir)
	return ok
}

// unusedKeptSlots is UnusedKeptSlots with the names it found.
func unusedKeptSlots(dir string) ([]string, bool) {
	var st unix.Stat_t
	if unix.Lstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Geteuid() {
		return nil, false
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	var names []string
	for _, e := range ents {
		if e.Type()&fs.ModeSocket == 0 || keptHeld(keptConnect(filepath.Join(dir, e.Name()))) {
			return nil, false
		}
		names = append(names, e.Name())
	}
	return names, true
}

// RemoveUnusedKeptSlots removes dir, a kept slots' folder, with the names in it, when UnusedKeptSlots says so as it
// runs; each name is looked at again just before it goes. A check that binds a slot meanwhile keeps the folder.
func RemoveUnusedKeptSlots(dir string) error {
	names, ok := unusedKeptSlots(dir)
	if !ok {
		return nil
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		if keptHeld(keptConnect(path)) {
			return nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ENOTEMPTY) {
		return err
	}
	return nil
}

// reservationAddress is the name the reservation on this helper's standard error is bound to ("" when it is none).
func reservationAddress() string {
	sa, err := unix.Getsockname(2)
	if u, ok := sa.(*unix.SockaddrUnix); err == nil && ok {
		return u.Name
	}
	return ""
}

// receiveOnReservation reads one datagram that waits on the reservation on this helper's standard error, never waiting.
func receiveOnReservation(buf []byte) (int, error) {
	n, _, err := unix.Recvfrom(2, buf, unix.MSG_DONTWAIT)
	return n, err
}
