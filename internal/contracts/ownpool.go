// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// OwnHelperPool gives this process a reservation pool no other process shares. A test binary calls it before its
// tests start a helper: on the user's pool it takes slots from the person's dashboard and from every other test
// binary, and is refused when they hold them all. A hook for tests, as StretchChecks is: not called outside them.
func OwnHelperPool() {
	helperReservationPool = fmt.Sprintf("tego.contracts-test.own.%d.%d", os.Getpid(), time.Now().UnixNano())
	keptSlotRoot = ownKeptSlotRoot()
}

// OwnHelpersLeft lists the helpers that still hold a slot of the pool OwnHelperPool gave this process, after waiting at
// most wait for them to end: each one's pid, or 0 for a helper stopped before it said who it is (holdReservation). A
// helper is found by the socket it holds, never by its /proc/<pid>/exe: a helper is undumpable, and that link of an
// undumpable process cannot be read by a process of the same user, so a search by it finds nothing. A hook for tests.
func OwnHelpersLeft(wait time.Duration) ([]int, error) {
	if helperReservationPool == agent.HelperSlotPool {
		return nil, errors.New("this process is on the user's helper pool: its helpers cannot be told from another command's")
	}
	deadline := time.Now().Add(wait)
	for {
		left, err := ownHelpers()
		if err != nil || len(left) == 0 || time.Now().After(deadline) {
			return left, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ownHelpers is one look at the sockets of this process's own pool: the abstract names and the ones in its folder.
func ownHelpers() ([]int, error) {
	sockets := map[string]string{} // by inode: a name taken again after its holder went is two sockets
	ours := func(name string) bool {
		return strings.HasPrefix(name, "@"+helperReservationPool+".") || keptSlotRoot != "" && strings.HasPrefix(name, keptSlotRoot+"/")
	}
	if err := eachUnixSocket(ours, func(_, inode string) { sockets[inode] = inode }); err != nil {
		return nil, err
	}
	var pids []int
	named := map[string]bool{}
	for pid, inode := range lockHolders(sockets) {
		pids = append(pids, pid)
		named[inode] = true
	}
	for inode := range sockets {
		if !named[inode] {
			pids = append(pids, 0)
		}
	}
	slices.Sort(pids)
	return pids, nil
}
