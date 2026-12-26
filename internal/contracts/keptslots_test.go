// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// keptFixture is a kept slots' folder of the test's own, as logind's runtime directory holds Tego's.
func keptFixture(t *testing.T) (string, *sys.FD) {
	t.Helper()
	root := ownKeptSlotRoot()
	if root == "" {
		t.Fatal("no folder for the kept slots")
	}
	prev := keptSlotRoot
	keptSlotRoot = root
	t.Cleanup(func() {
		keptSlotRoot = prev
		// A test of the modes that failed may have left a folder its owner cannot list.
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, _ error) error {
			if d != nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		_ = os.RemoveAll(root)
	})
	folder, dir, err := keptSlotFolder(uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	return folder, dir
}

func bindAt(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// staleAt leaves at path the file of a socket that is gone, as a holder that ended without removing its name does.
func staleAt(t *testing.T, path string) {
	t.Helper()
	if err := bindAt(t, path).Close(); err != nil {
		t.Fatal(err)
	}
}

// listening says whether a socket holds path: a datagram connect reaches it.
func listening(path string) bool { return keptHeld(keptConnect(path)) }

// received reads one datagram waiting on conn, as a worker's receiveOnReservation reads its reservation.
func received(conn *net.UnixConn) func([]byte) (int, error) {
	return func(buf []byte) (int, error) {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := conn.ReadFromUnix(buf)
		return n, err
	}
}

// mode is the permission bits of path, not followed through a link.
func mode(t *testing.T, path string) uint32 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Mode & 0o7777
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

func names(t *testing.T, folder string) []string {
	t.Helper()
	ents, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// A kept slot whose holder is gone leaves a file nobody listens on: the next check takes the slot over, and nothing
// but the slot's own name is left in the folder.
func TestKeptSlotOfAGoneHolderIsBoundAgain(t *testing.T) {
	folder, dir := keptFixture(t)
	path := filepath.Join(folder, "7")
	staleAt(t, path)
	if listening(path) {
		t.Fatal("a closed socket's file still answers: the case proves nothing")
	}
	conn, err := reserveKept(net.ListenUnixgram, folder, dir, 7)
	if err != nil {
		t.Fatalf("the gone holder's slot: %v, want it taken over", err)
	}
	defer closeReservation(conn)
	if !listening(path) {
		t.Fatal("the slot's name does not reach the new socket")
	}
	if got := names(t, folder); len(got) != 1 || got[0] != "7" {
		t.Fatalf("the folder holds %v, want only the slot's name", got)
	}
	if got := conn.LocalAddr().String(); got != path {
		t.Fatalf("the reservation is bound at %q, want the slot's name %q", got, path)
	}
}

// A live holder keeps its slot: the check is told the slot is taken, and the holder's file is untouched.
func TestKeptSlotOfALiveHolderIsTaken(t *testing.T) {
	folder, dir := keptFixture(t)
	path := filepath.Join(folder, "7")
	holder := bindAt(t, path)
	defer holder.Close()
	before := inode(t, path)
	if _, err := reserveKept(net.ListenUnixgram, folder, dir, 7); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("a live holder's slot: %v, want EADDRINUSE", err)
	}
	if inode(t, path) != before || !listening(path) {
		t.Fatal("the live holder's name was changed")
	}
}

// A take-over looks again under the lock: a slot another check bound between the first look and the lock is left to
// it, and the lock is gone afterwards.
func TestKeptSlotTakeOverLooksAgainUnderTheLock(t *testing.T) {
	folder, dir := keptFixture(t)
	path := filepath.Join(folder, "7")
	holder := bindAt(t, path)
	defer holder.Close()
	before := inode(t, path)
	if _, err := takeStaleSlot(net.ListenUnixgram, folder, dir, "7"); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("a take-over of a live name: %v, want EADDRINUSE", err)
	}
	if inode(t, path) != before || !listening(path) {
		t.Fatal("the live holder lost its name")
	}
	if got := names(t, folder); len(got) != 1 {
		t.Fatalf("the folder holds %v, want only the holder's name", got)
	}
}

// A lock whose holder ended while holding it is taken over; a live lock leaves a stale slot for later, untouched.
func TestKeptSlotLock(t *testing.T) {
	t.Run("stale lock", func(t *testing.T) {
		folder, dir := keptFixture(t)
		staleAt(t, filepath.Join(folder, keptLockName))
		staleAt(t, filepath.Join(folder, "7"))
		conn, err := reserveKept(net.ListenUnixgram, folder, dir, 7)
		if err != nil {
			t.Fatalf("a stale slot behind a stale lock: %v, want it taken over", err)
		}
		defer closeReservation(conn)
		if got := names(t, folder); len(got) != 1 || got[0] != "7" {
			t.Fatalf("the folder holds %v, want only the slot's name", got)
		}
	})
	t.Run("live lock", func(t *testing.T) {
		folder, dir := keptFixture(t)
		lock := bindAt(t, filepath.Join(folder, keptLockName))
		defer lock.Close()
		path := filepath.Join(folder, "7")
		staleAt(t, path)
		before := inode(t, path)
		if _, err := reserveKept(net.ListenUnixgram, folder, dir, 7); !errors.Is(err, unix.EADDRINUSE) {
			t.Fatalf("a stale slot while another check holds the lock: %v, want EADDRINUSE", err)
		}
		if inode(t, path) != before || !listening(filepath.Join(folder, keptLockName)) {
			t.Fatal("the slot or the live lock was changed")
		}
	})
}

// Checks that look at a stale slot at once: one takes it, the others are told it is taken, and the slot's name
// reaches the one that took it.
func TestKeptSlotStaleTakeOverHasOneWinner(t *testing.T) {
	folder, dir := keptFixture(t)
	path := filepath.Join(folder, "7")
	staleAt(t, path) // each round's winner, closed at the round's end, leaves the next round's stale file
	for round := range 50 {
		var wg sync.WaitGroup
		got := make([]*net.UnixConn, 4)
		for i := range got {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if conn, err := reserveKept(net.ListenUnixgram, folder, dir, 7); err == nil {
					got[i] = conn
				}
			}()
		}
		wg.Wait()
		winners := 0
		for _, conn := range got {
			if conn != nil {
				winners++
			}
		}
		if winners != 1 || !listening(path) {
			t.Fatalf("round %d: %d checks took the stale slot, want exactly one, its name reaching it", round, winners)
		}
		// A lock its taker could not remove (another check had moved it away for a moment) may stay behind, with
		// nobody listening on it: the next lock takes it over.
		for _, name := range names(t, folder) {
			if name != "7" && listening(filepath.Join(folder, name)) {
				t.Fatalf("round %d: %s in the folder is still held", round, name)
			}
		}
		for _, conn := range got {
			if conn != nil {
				closeReservation(conn)
			}
		}
	}
}

// A worker removes its slot's name as it ends, bound at a free name or after a take-over: the next check binds it
// directly. An abstract name, and a name that is no slot's, are left alone.
func TestKeptSlotWorkerReleasesItsName(t *testing.T) {
	folder, dir := keptFixture(t)
	for _, stale := range []bool{false, true} {
		t.Run(fmt.Sprintf("taken-over=%v", stale), func(t *testing.T) {
			path := filepath.Join(folder, "7")
			if stale {
				staleAt(t, path)
			}
			conn, err := reserveKept(net.ListenUnixgram, folder, dir, 7)
			if err != nil {
				t.Fatal(err)
			}
			releaseKeptSlot(conn.LocalAddr().String(), received(conn))
			closeReservation(conn)
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the slot's name is still there after its worker ended: %v", err)
			}
		})
	}
	other := filepath.Join(folder, keptLockName)
	lock := bindAt(t, other)
	defer lock.Close()
	releaseKeptSlot(other, received(lock))
	releaseKeptSlot("@"+other, received(lock))
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("a name that is no slot's was removed: %v", err)
	}
}

// A worker whose slot's name another check holds now leaves it: that check found the name gone (a take-over in the
// moment the lock was broken) and bound it, and removing it would leave that check's worker with no name in its turn.
func TestKeptSlotWorkerLeavesANameItNoLongerHolds(t *testing.T) {
	folder, dir := keptFixture(t)
	path := filepath.Join(folder, "7")
	first, err := reserveKept(net.ListenUnixgram, folder, dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReservation(first)
	if err := unix.Unlink(path); err != nil {
		t.Fatal(err)
	}
	second, err := reserveKept(net.ListenUnixgram, folder, dir, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReservation(second)
	before := inode(t, path)
	releaseKeptSlot(first.LocalAddr().String(), received(first))
	if _, err := os.Lstat(path); err != nil || inode(t, path) != before || !listening(path) {
		t.Fatalf("the first worker removed the name the second holds: %v", err)
	}
	releaseKeptSlot(second.LocalAddr().String(), received(second))
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the second worker did not remove its own name: %v", err)
	}
}

// A kept slot's stale file whose mode a run changed (a connect then answers EACCES, as for a held one) gets 0600 again
// and is taken over, and so is a stale lock whose mode was changed: neither keeps the slot from the person until logout.
func TestKeptSlotFilesThatLostTheirModeAreTakenOver(t *testing.T) {
	folder, dir := keptFixture(t)
	for _, name := range []string{"7", keptLockName} {
		staleAt(t, filepath.Join(folder, name))
		if err := os.Chmod(filepath.Join(folder, name), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := keptConnect(filepath.Join(folder, "7")); !errors.Is(err, unix.EACCES) {
		t.Fatalf("a connect to the file at mode 0: %v, want EACCES: the case proves nothing", err)
	}
	conn, err := reserveKept(net.ListenUnixgram, folder, dir, 7)
	if err != nil {
		t.Fatalf("the stale slot whose file lost its mode: %v, want it taken over", err)
	}
	defer closeReservation(conn)
	if got := names(t, folder); len(got) != 1 || got[0] != "7" {
		t.Fatalf("the folder holds %v, want only the slot's name", got)
	}
}

// Each use of the kept slots' folder gives Tego's two folders mode 0700 again, whatever a run at tier landlock (where
// no Landlock right governs chmod) set: a folder the person cannot enter or write would keep every kept slot from the
// person until logout.
func TestKeptSlotFolderGetsItsModeBack(t *testing.T) {
	folder, dir := keptFixture(t)
	_ = dir.Close()
	for _, m := range []os.FileMode{0, 0o500, 0o777} {
		t.Run(fmt.Sprintf("%#o", m), func(t *testing.T) {
			if err := os.Chmod(folder, m); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Dir(folder), m); err != nil {
				t.Fatal(err)
			}
			got, dir, err := keptSlotFolder(uint32(os.Geteuid()))
			if err != nil {
				t.Fatalf("the folder at mode %#o: %v, want it in use again", m, err)
			}
			_ = dir.Close()
			if got != folder || mode(t, folder) != 0o700 || mode(t, filepath.Dir(folder)) != 0o700 {
				t.Fatalf("after a use: %s at %#o and its parent at %#o, want both 0700", got, mode(t, folder), mode(t, filepath.Dir(folder)))
			}
		})
	}
}

// The person's check takes a kept slot when a run left the kept slots' folder, and Tego's folder above it, at mode 0
// while it held every abstract name of the pool, the kept slots' ones included.
func TestPersonsCheckTakesAKeptSlotWhenItsFolderLostItsMode(t *testing.T) {
	folder, dir := keptFixture(t)
	_ = dir.Close()
	allWorkers, governed, pool := processWorkers, governedWorkers, helperReservationPool
	processWorkers, governedWorkers = helperPools(8)
	helperReservationPool = fmt.Sprintf("tego.contracts-test.keptmode.%d.%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { processWorkers, governedWorkers, helperReservationPool = allWorkers, governed, pool })
	euid := uint32(os.Geteuid())
	for slot := range 8 {
		holder := bindAt(t, fmt.Sprintf("@%s.%d.%d", helperReservationPool, euid, slot))
		t.Cleanup(func() { _ = holder.Close() })
	}
	keptFolder, dir, err := keptSlotFolder(euid)
	if err != nil {
		t.Fatal(err)
	}
	_ = dir.Close()
	for _, d := range []string{keptFolder, filepath.Dir(keptFolder)} {
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(keptFolder), 0o700); _ = os.Chmod(keptFolder, 0o700) })
	reservation, lease, err := reserveHelper(admissionCtx(t), euid, false)
	if err != nil {
		t.Fatalf("the person's check with the folder at mode 0 and every name held: %v, want a kept slot", err)
	}
	closePipe(lease)
	defer closeReservation(reservation)
	if got, want := reservation.LocalAddr().String(), filepath.Join(keptFolder, "7"); got != want {
		t.Fatalf("the person's check took %q, want the kept slot %q (kept folders under %s)", got, want, folder)
	}
}

// A kept slot that fails in its folder for any reason but a holder (here a folder that refuses every bind) does not end
// the person's check: the kept slot is taken by its abstract name, as where there is no folder. With that name held
// too, the refusal says how many slots were tried and why the folder was not used.
func TestPersonsCheckTakesTheKeptNameWhenItsFolderFails(t *testing.T) {
	keptFixture(t)
	allWorkers, governed, pool := processWorkers, governedWorkers, helperReservationPool
	processWorkers, governedWorkers = helperPools(8)
	helperReservationPool = fmt.Sprintf("tego.contracts-test.keptfail.%d.%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { processWorkers, governedWorkers, helperReservationPool = allWorkers, governed, pool })
	euid := uint32(os.Geteuid())
	for slot := range 7 {
		holder := bindAt(t, fmt.Sprintf("@%s.%d.%d", helperReservationPool, euid, slot))
		t.Cleanup(func() { _ = holder.Close() })
	}
	refusing := func(network string, addr *net.UnixAddr) (*net.UnixConn, error) {
		if filepath.IsAbs(addr.Name) {
			return nil, &net.OpError{Op: "listen", Net: network, Addr: addr, Err: os.NewSyscallError("bind", unix.EROFS)}
		}
		return net.ListenUnixgram(network, addr)
	}
	reservation, lease, err := reserveHelperWith(admissionCtx(t), euid, false, refusing)
	if err != nil {
		t.Fatalf("the person's check with a folder that refuses every bind: %v, want the kept slot by its name", err)
	}
	closePipe(lease)
	name := fmt.Sprintf("@%s.%d.%d", helperReservationPool, euid, 7)
	if got := reservation.LocalAddr().String(); got != name {
		t.Fatalf("the person's check took %q, want the kept slot's abstract name %q", got, name)
	}
	_, _, err = reserveHelperWith(admissionCtx(t), euid, false, refusing)
	closeReservation(reservation)
	if err == nil || !strings.Contains(err.Error(), "8 filesystem helpers are still alive") ||
		!strings.Contains(err.Error(), "the folder of the slots kept for your own checks could not be used") ||
		!strings.Contains(err.Error(), "read-only file system") {
		t.Fatalf("a person's check with every slot held: %v, want the 8 slots tried and why the folder was not used", err)
	}
}

// A test binary's kept slots' folders go when it has ended: the next one removes those whose process is gone, and
// leaves those of live processes and every other name alone.
func TestOwnKeptSlotRootsOfEndedTestBinariesAreRemoved(t *testing.T) {
	base := t.TempDir()
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Kill(gone.Process.Pid, 0); !errors.Is(err, unix.ESRCH) {
		t.Skipf("pid %d is in use again: %v", gone.Process.Pid, err)
	}
	ended := filepath.Join(base, fmt.Sprintf("%s%d-1", keptRootPrefix, gone.Process.Pid))
	keep := []string{
		filepath.Join(base, fmt.Sprintf("%s%d-2", keptRootPrefix, os.Getpid())),
		filepath.Join(base, fmt.Sprintf("%s%d-3", keptRootPrefix, os.Getppid())),
		filepath.Join(base, fmt.Sprintf("other-%d-4", gone.Process.Pid)),
	}
	for _, d := range append(keep, ended) {
		if err := os.MkdirAll(filepath.Join(d, strconv.Itoa(os.Geteuid()), "tego"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// What a failed test of the modes leaves: folders their owner cannot list.
	for _, d := range []string{filepath.Join(ended, strconv.Itoa(os.Geteuid()), "tego"), ended} {
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
	}
	sweepKeptSlotRoots(base)
	if _, err := os.Lstat(ended); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder of an ended test binary is still there: %v", err)
	}
	for _, d := range keep {
		if _, err := os.Lstat(d); err != nil {
			t.Errorf("%s was removed: %v", filepath.Base(d), err)
		}
	}
}

// A person's worker on a kept slot holds the slot's name while it lives and removes it as it ends, so the next check
// binds the name directly.
func TestPersonsWorkerRemovesItsKeptSlotAsItEnds(t *testing.T) {
	standsAt(t, false, nil)
	keptFixture(t)
	allWorkers, governed, pool := processWorkers, governedWorkers, helperReservationPool
	processWorkers, governedWorkers = helperPools(8)
	helperReservationPool = fmt.Sprintf("tego.contracts-test.keptworker.%d.%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { processWorkers, governedWorkers, helperReservationPool = allWorkers, governed, pool })
	euid := uint32(os.Geteuid())
	for slot := range 8 {
		holder := bindAt(t, fmt.Sprintf("@%s.%d.%d", helperReservationPool, euid, slot))
		t.Cleanup(func() { _ = holder.Close() })
	}
	folder, dir, err := keptSlotFolder(euid)
	if err != nil {
		t.Fatal(err)
	}
	_ = dir.Close()
	path := filepath.Join(folder, "7")
	ctx, closeSession := WithHelperSession(context.Background())
	if _, err := HelperExchange(ctx, "test-operation-context", nil); err != nil {
		closeSession()
		t.Fatalf("the person's exchange with every shared name held: %v", err)
	}
	if !listening(path) {
		closeSession()
		t.Fatal("the worker does not hold the kept slot's name")
	}
	closeSession()
	testutil.Eventually(t, func() bool {
		_, err := os.Lstat(path)
		return errors.Is(err, os.ErrNotExist)
	}, "the worker removes its kept slot's name as it ends")
}

// A person's worker whose caller has already gone, so that the reply pipe has no reader when the worker writes its first
// frame, still ends by its own exit and removes its kept slot's name. Go ends a process that writes to a closed pipe on
// descriptor 1 with SIGPIPE, with no deferred function run: a caller that closes its pipes right after its reply, while
// the worker is about to write the next header (what a busy machine makes of the usual order), left the name behind.
// The caller here is gone before the worker exists, so the order is the same on every machine.
func TestWorkerWhoseCallerIsGoneRemovesItsKeptSlot(t *testing.T) {
	standsAt(t, false, nil)
	keptFixture(t)
	allWorkers, governed, pool := processWorkers, governedWorkers, helperReservationPool
	processWorkers, governedWorkers = helperPools(8)
	helperReservationPool = fmt.Sprintf("tego.contracts-test.keptgone.%d.%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { processWorkers, governedWorkers, helperReservationPool = allWorkers, governed, pool })
	euid := uint32(os.Geteuid())
	for slot := range 8 {
		holder := bindAt(t, fmt.Sprintf("@%s.%d.%d", helperReservationPool, euid, slot))
		t.Cleanup(func() { _ = holder.Close() })
	}
	reservation, lease, err := reserveHelper(admissionCtx(t), euid, false)
	if err != nil {
		t.Fatal(err)
	}
	path := reservation.LocalAddr().String()
	if !filepath.IsAbs(path) {
		t.Fatalf("the check took %q, want a kept slot's file", path)
	}
	input, send, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	receive, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	closePipe(receive) // the caller is gone: the worker's first frame meets a pipe nobody reads
	cmd := helperProcess("launcher", input, output, lease)
	if _, err := proc.Start(cmd); err != nil {
		t.Fatal(err)
	}
	closePipe(lease)
	closeReservation(reservation)
	closePipe(input)
	closePipe(output)
	t.Cleanup(func() { closePipe(send) })
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the launcher: %v", err)
	}
	testutil.Eventually(t, func() bool {
		_, err := os.Lstat(path)
		return errors.Is(err, os.ErrNotExist)
	}, "the worker removes its kept slot's name as it ends")
}

// The person's check takes a kept slot while every abstract name of the pool, the kept slots' included, is held: the
// kept slots are no names a program could bind. A governed check is refused, as before.
func TestPersonsCheckTakesAKeptSlotWhileEveryNameIsHeld(t *testing.T) {
	folder, _ := keptFixture(t)
	allWorkers, governed, pool := processWorkers, governedWorkers, helperReservationPool
	processWorkers, governedWorkers = helperPools(8)
	helperReservationPool = fmt.Sprintf("tego.contracts-test.kept.%d.%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { processWorkers, governedWorkers, helperReservationPool = allWorkers, governed, pool })
	euid := uint32(os.Geteuid())
	for slot := range 8 {
		holder := bindAt(t, fmt.Sprintf("@%s.%d.%d", helperReservationPool, euid, slot))
		t.Cleanup(func() { _ = holder.Close() })
	}
	reservation, lease, err := reserveHelper(admissionCtx(t), euid, false)
	if err != nil {
		t.Fatalf("the person's check with every name held: %v, want a kept slot", err)
	}
	closePipe(lease)
	defer closeReservation(reservation)
	keptFolder, dir, err := keptSlotFolder(euid)
	if err != nil {
		t.Fatal(err)
	}
	_ = dir.Close()
	if got, want := reservation.LocalAddr().String(), filepath.Join(keptFolder, strconv.Itoa(7)); got != want {
		t.Fatalf("the person's check took %q, want the kept slot %q (kept folders under %s)", got, want, folder)
	}
	if _, _, err := reserveHelper(admissionCtx(t), euid, true); err == nil {
		t.Fatal("a governed check took a slot with every shared name held")
	}
}
