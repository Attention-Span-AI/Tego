// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/runscope"
	"github.com/attention-span-ai/tego/internal/testutil/answertest"
)

// testAdmissionWait is how long these tests give a slot wait that must refuse: the production wait is the exchange's
// start-up budget (StartTimeout), far too long for a test whose pool is full on purpose.
const testAdmissionWait = time.Second * raceScale

// admissionCtx is a context that ends after testAdmissionWait.
func admissionCtx(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testAdmissionWait)
	t.Cleanup(cancel)
	return ctx
}

// slotHolders are reservations whose workers do not exit, in a pool of the test's own. Who holds which slot decides
// what the next request gets, and no clock does: a request that finds every slot it may take held is given up after
// slotPasses looks at all of them.
type slotHolders struct {
	t      *testing.T
	leases []*os.File
	passes int // how often the last request looked at every slot it may take
}

// slotPasses is how many full looks at a held pool a request is let make: more than one shows that it waits.
const slotPasses = 2

func holdSlots(t *testing.T) *slotHolders {
	t.Helper()
	prev, prevAll, prevGoverned := helperReservationPool, processWorkers, governedWorkers
	helperReservationPool = fmt.Sprintf("tego.contracts-test.%x", sha256.Sum256([]byte(t.Name()+fmt.Sprint(os.Getpid()))))
	// Pools of its own: a worker another test left to exit holds no place in them.
	processWorkers, governedWorkers = helperPools(helperLimit)
	// The holders are this test process, and how long it has run is not held here: their age is not known.
	fixHolders(t, 0, nil, nil, nil)
	h := &slotHolders{t: t}
	t.Cleanup(func() {
		for _, lease := range h.leases {
			closePipe(lease)
		}
		helperReservationPool, processWorkers, governedWorkers = prev, prevAll, prevGoverned
	})
	return h
}

// take makes one request for a slot, holds the slot it gets as a worker does until it exits, and returns its number.
func (h *slotHolders) take(governed bool) (slot int, err error) {
	h.t.Helper()
	ctx, cancel := context.WithCancel(h.t.Context())
	defer cancel()
	held, slots := 0, len(helperSlots(governed))
	listener, lease, err := reserveHelperWith(ctx, uint32(os.Geteuid()), governed, func(network string, address *net.UnixAddr) (*net.UnixConn, error) {
		conn, err := net.ListenUnixgram(network, address)
		if errors.Is(err, unix.EADDRINUSE) {
			if held++; held == slotPasses*slots {
				cancel()
			}
		}
		return conn, err
	})
	h.passes = held / slots
	if err != nil {
		return 0, err
	}
	h.leases = append(h.leases, lease)
	name := listener.LocalAddr().String()
	// The request closes its end; the lease is the worker's fd 2, alive until the worker exits.
	closeReservation(listener)
	slot, err = strconv.Atoi(name[strings.LastIndexAny(name, "./")+1:])
	if err != nil {
		h.t.Fatalf("the reservation %q names no slot", name)
	}
	return slot, nil
}

// fillGoverned holds every slot governed requests can get, and returns how many that is.
func (h *slotHolders) fillGoverned() int {
	h.t.Helper()
	shared := helperLimit - personHelperReserve
	for i := range shared {
		slot, err := h.take(true)
		if err != nil {
			h.t.Fatalf("governed check %d of %d: %v", i+1, shared, err)
		}
		if slot >= shared {
			h.t.Fatalf("governed check %d took slot %d, one of those kept for a person (from %d)", i+1, slot, shared)
		}
	}
	return shared
}

// A governed program's checks can never use up what a person's check needs. A worker's kernel reservation outlives
// its request until the worker exits, so here every slot a governed request may take is held by a worker that does
// not exit: the next governed check waits and gets the bounded refusal, the person's checks get each slot kept for
// them while the governed ones hold all of theirs, and the bound on all slots still holds.
func TestHelperReservationKeepsPersonsSlotsFromGovernedBurst(t *testing.T) {
	h := holdSlots(t)
	shared := h.fillGoverned()
	_, err := h.take(true)
	// It says how many it tried: the governed share, never the whole pool.
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%d filesystem helpers are still alive", shared)) {
		t.Fatalf("a governed check past the governed share: %v, want the bounded refusal", err)
	}
	if h.passes < slotPasses {
		t.Errorf("the governed check was refused after %d looks at its slots, want it to wait for one until it is given up", h.passes)
	}
	for i := range personHelperReserve {
		slot, err := h.take(false)
		if err != nil {
			t.Fatalf("the person's check %d behind a governed burst: %v; want it admitted on a kept slot", i+1, err)
		}
		if slot < shared {
			t.Fatalf("the person's check %d got slot %d, which a governed check holds", i+1, slot)
		}
	}
	if _, err := h.take(false); err == nil || !strings.Contains(err.Error(), "filesystem helpers are still alive") {
		t.Fatalf("a check past all %d slots: %v, want the bounded refusal", helperLimit, err)
	}
}

// The same through a request's whole start: with every governed slot of this process and of the kernel held, the
// person's request starts a real worker, on a slot kept for them.
func TestPersonsHelperStartsWhileGovernedOnesHoldAllTheirSlots(t *testing.T) {
	standsAt(t, false, nil)
	h := holdSlots(t)
	shared := h.fillGoverned()
	for range shared {
		release, err := admitWorker(t.Context(), true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	}
	person := startedHelper(t, WithGovernedCaller(t.Context(), func() bool { return false }))
	slot, err := strconv.Atoi(person.slot[strings.LastIndexAny(person.slot, "./")+1:])
	if err != nil || slot < shared {
		t.Fatalf("the person's worker holds %q, want one of the slots from %d", person.slot, shared)
	}
	if pid := workerOf(t, person); pid <= 0 {
		t.Fatalf("the person's worker did not answer: pid %d", pid)
	}
}

// The same within this process: governed workers take at most the governed share of processWorkers.
func TestHelperAdmissionKeepsPersonsWorkersFromGovernedBurst(t *testing.T) {
	holdSlots(t)
	ended, end := context.WithCancel(t.Context())
	end()
	var releases []func()
	t.Cleanup(func() {
		for _, release := range releases {
			release()
		}
	})
	// A request whose time has ended still takes a place that is free, at the select's choice, and never one that is
	// not: asked often enough, it says which without a wait. A free place is missed 256 times in a row with a chance
	// of (3/4)^256, about 1 in 10^32.
	admit := func(governed bool) (err error) {
		for range 256 {
			var release func()
			if release, err = admitWorker(ended, governed); err == nil {
				releases = append(releases, release)
				return nil
			}
		}
		return err
	}
	for i := range cap(processWorkers) - helperReserve(cap(processWorkers)) {
		if err := admit(true); err != nil {
			t.Fatalf("governed worker %d: %v", i+1, err)
		}
	}
	if err := admit(true); err == nil || !strings.Contains(err.Error(), "filesystem helpers are still alive") {
		t.Fatalf("a governed worker past the governed share: %v, want the bounded refusal", err)
	}
	for i := range max(helperReserve(cap(processWorkers)), 1) {
		if err := admit(false); err != nil {
			t.Fatalf("the person's worker %d behind a governed burst: %v", i+1, err)
		}
	}
	if err := admit(false); err == nil {
		t.Fatalf("a worker past all %d slots was admitted", cap(processWorkers))
	}
	for _, release := range releases {
		release()
	}
	releases = nil
	if len(processWorkers) != 0 || len(governedWorkers) != 0 {
		t.Fatalf("released workers left %d slots and %d governed slots taken", len(processWorkers), len(governedWorkers))
	}
}

// A request of a process outside every run is governed only when its context says so, and the question is asked
// once, when first needed.
func TestGovernedCallerAsksOnce(t *testing.T) {
	standsAt(t, false, nil)
	if GovernedCaller(context.Background()) {
		t.Fatal("an unmarked request is governed")
	}
	asked := 0
	ctx := WithGovernedCaller(context.Background(), func() bool { asked++; return true })
	if asked != 0 {
		t.Fatal("marking asked")
	}
	first, second := GovernedCaller(ctx), GovernedCaller(ctx)
	if !first || !second || asked != 1 {
		t.Fatalf("governed %v then %v, asked %d times, want true twice, asked once", first, second, asked)
	}
}

// standsAt makes this process's run membership, as GovernedCaller reads it, in and err, for the test.
func standsAt(t *testing.T, in bool, err error) {
	t.Helper()
	prevSelf, prevGoverned := selfAnswer, processGoverned
	selfAnswer = func() runscope.Answer {
		switch {
		case err != nil:
			return answertest.Recorded(runscope.CauseProbeError, 0)
		case in:
			return answertest.Inside(runscope.CauseGoverned)
		}
		return answertest.Outside()
	}
	processGoverned = membership()
	t.Cleanup(func() { selfAnswer, processGoverned = prevSelf, prevGoverned })
}

// A helper request that carries no marker is classified by this process's own run membership, once: inside a run,
// or where it cannot tell, it is a governed program's and never takes a reserved slot, whatever entry point made it
// (finding 1 of the review of the root-suite fixes: tego-control's rules, guide and setup commands set no marker and
// took the reserve first). A marker never makes a process inside a run ungoverned. Only a process shown to be outside
// every run takes the reserve with an unmarked request.
func TestUnmarkedRequestIsGovernedInsideARun(t *testing.T) {
	notOutside := func(t *testing.T, ctx context.Context) {
		t.Helper()
		h := holdSlots(t)
		h.fillGoverned()
		_, err := h.take(GovernedCaller(ctx))
		if err == nil {
			t.Fatal("a request of a process inside a run, or one that cannot tell, took a reserved slot")
		}
		if !strings.Contains(err.Error(), "filesystem helpers are still alive") {
			t.Fatalf("got %v, want the bounded refusal a governed request gets", err)
		}
	}
	t.Run("inside a run, unmarked", func(t *testing.T) {
		standsAt(t, true, nil)
		notOutside(t, context.Background())
	})
	t.Run("cannot tell, unmarked", func(t *testing.T) {
		standsAt(t, false, errors.New("runscope: read /proc/self/cgroup: permission denied"))
		notOutside(t, context.Background())
	})
	t.Run("inside a run, marked as a person's", func(t *testing.T) {
		standsAt(t, true, nil)
		notOutside(t, WithGovernedCaller(context.Background(), func() bool { return false }))
	})
	t.Run("outside every run, unmarked", func(t *testing.T) {
		asked := 0
		standsAt(t, false, nil)
		prev := selfAnswer
		selfAnswer = func() runscope.Answer { asked++; return prev() }
		first, second := GovernedCaller(context.Background()), GovernedCaller(context.Background())
		if first || second || asked != 1 {
			t.Fatalf("a process outside every run: governed, or asked %d times, want ungoverned and asked once", asked)
		}
	})
}

// The local governed bound and the kernel names a governed request may try derive from one value (helperReserve):
// for every pool size the governed workers' bound is the pool less its reserve, a governed request tries exactly that
// many names and none of the reserve, and any other request tries the reserve first. The bound was fixed at
// helperLimit-personHelperReserve while the names scaled with the pool, so a test's smaller pool got a governed bound
// that did not follow it.
func TestGovernedBoundAndReserveAreOneValue(t *testing.T) {
	prevAll, prevGoverned := processWorkers, governedWorkers
	t.Cleanup(func() { processWorkers, governedWorkers = prevAll, prevGoverned })
	for _, limit := range []int{4, 8, 16, helperLimit, 64} {
		processWorkers, governedWorkers = helperPools(limit)
		governed, other := helperSlots(true), helperSlots(false)
		reserve := helperReserve(limit)
		if cap(processWorkers) != limit || cap(governedWorkers) != limit-reserve || len(governed) != limit-reserve ||
			len(other) != limit {
			t.Errorf("pool %d: governed bound %d, governed names %d, other names %d, want %d, %d and %d", limit,
				cap(governedWorkers), len(governed), len(other), limit-reserve, limit-reserve, limit)
		}
		for _, slot := range governed {
			if slot >= limit-reserve {
				t.Errorf("pool %d: a governed request tries reserved name %d", limit, slot)
			}
		}
		for i, slot := range other[:reserve] {
			if slot < limit-reserve {
				t.Errorf("pool %d: another request's try %d is shared name %d, want the reserve first", limit, i, slot)
			}
		}
	}
}
