// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// What the cycles test (livepause_integration_test.go) accepts of a pause the launcher could not make at once, and
// nothing else.

// unconfirmedFreeze is the text of cgroup.ErrNotFrozen, the reason the launcher logs for a freeze that cgroup.events
// did not confirm in time (the run is thawed again and the pause retried).
const unconfirmedFreeze = "the freezer did not reach the asked state in time"

// unconfirmedWithItsThaw matches the launcher's log line of exactly that: the whole err value is the freezer's own
// message (no "the pause did not freeze: ..." from a drain, and no "; the thaw after it failed too" after it).
var unconfirmedWithItsThaw = regexp.MustCompile(`err="cgroup: ` + unconfirmedFreeze + `: [^;"]*"$`)

// isUnconfirmedFreeze says whether a pauseWarns line is an unconfirmed freeze whose thaw took.
func isUnconfirmedFreeze(line string) bool { return unconfirmedWithItsThaw.MatchString(line) }

// drainTimeoutLine matches the launcher's log line of a drain that timed out, as the supervisor words it
// (Loop.oldestInFlight): when it was logged, how many calls were in flight, the oldest one's thread and age, and the
// stage that call's handler is at with the time it has been there.
var drainTimeoutLine = regexp.MustCompile(`^time=(\S+) level=WARN .*err="the pause did not freeze: supervisor: received notifications are still ` +
	`unanswered: (\d+) in flight; oldest: (\S+) of thread (\d+) for (\S+), (.+) for (\S+)"$`)

const (
	// slowStage is the one stage a slow machine stretches without the product being at fault: the handler waits for the
	// open deputy's reply, and the deputy's own create or open is stalled in the kernel (its task in state D). A
	// handler deciding or answering has no such wait, so a call stuck there is a defect.
	slowStage = "waiting for the deputy's reply"
	// slowCallAge is the oldest a call may be when the drain gives up on it and still be a slow machine's: the drain's
	// bound plus the time the call had waited before the gate closed, four times over. Older is a stuck call.
	slowCallAge = 4 * drainBudget
)

// slowCall is the call a tolerated drain timeout waited for: its thread and the instant it was received, so the
// launcher's next attempt can tell the same call, still unanswered, from another.
type slowCall struct {
	thread string
	recv   time.Time
}

// tolerableMiss says whether a pauseWarns line is a miss the cycles test accepts, and else why not. An unconfirmed
// freeze whose thaw took is one. A drain that timed out is one only when its oldest call is at slowStage, is no older
// than slowCallAge, and is not the call the last tolerated timeout (last) waited for: that one is stuck, or its count
// leaked. last is updated by a tolerated drain timeout.
func tolerableMiss(line string, last *slowCall) (ok bool, why string) {
	if isUnconfirmedFreeze(line) {
		return true, ""
	}
	m := drainTimeoutLine.FindStringSubmatch(line)
	if m == nil {
		return false, "neither an unconfirmed freeze nor a drain timeout"
	}
	logged, err := time.Parse(time.RFC3339Nano, m[1])
	if err != nil {
		return false, "its time is unreadable: " + err.Error()
	}
	age, err := time.ParseDuration(m[5])
	if err != nil {
		return false, "the call's age is unreadable: " + err.Error()
	}
	switch {
	case m[6] != slowStage:
		return false, fmt.Sprintf("the oldest call (%s of thread %s, %s old) is %s, which no slow machine explains", m[3], m[4], m[5], m[6])
	case age > slowCallAge:
		return false, fmt.Sprintf("the oldest call (%s of thread %s) is %s old, over the %v a slow machine explains", m[3], m[4], m[5], slowCallAge)
	}
	call := slowCall{thread: m[4], recv: logged.Add(-age)}
	if last.thread == call.thread && call.recv.Sub(last.recv).Abs() < 100*time.Millisecond {
		return false, fmt.Sprintf("the call of thread %s is still unanswered at the next attempt (received %s)", call.thread, call.recv.Format(time.RFC3339Nano))
	}
	*last = call
	return true, ""
}

// checkPauseLines says what is wrong with whys, the run's pause lines of a cycles test in ledger order, or nil. What a
// person who presses Pause is promised: every pause is confirmed (run-paused) and lasts until its resume (run-resumed),
// and one that did not take at the first try is said once (pause-failed) before the launcher's own next try puts it in
// force. misses are the launcher's failed tries the test read and judged (tolerableMiss), late the pauses `tego pause`
// stopped waiting for. How many of the pauses needed a second try is the machine's speed and is not judged, with one
// exception: when no pause at all took at once, no slow moment explains it.
func checkPauseLines(whys []string, rounds, misses, late int) error {
	cycle, failed, step := 0, 0, 0 // step: 0 before the pause, 1 after its pause-failed, 2 while paused
	for i, why := range whys {
		switch {
		case why == record.GapPauseFailed && step == 0:
			failed++
			step = 1
		case why == record.GapRunPaused && step < 2:
			step = 2
		case why == record.GapRunResumed && step == 2:
			cycle++
			step = 0
		default:
			return fmt.Errorf("pause line %d of %d, in cycle %d of %d, is %s, which cannot follow the one before it: %v",
				i+1, len(whys), cycle+1, rounds, why, whys[max(0, i-3):i+1])
		}
	}
	switch {
	case cycle != rounds || step != 0:
		return fmt.Errorf("the pause lines hold %d whole cycles, want %d; the last lines are %v", cycle, rounds, whys[max(0, len(whys)-3):])
	case failed > misses:
		return fmt.Errorf("%d pause-failed lines, and the launcher's log gave the reason of only %d", failed, misses)
	case rounds > 1 && failed+late >= rounds:
		return fmt.Errorf("not one of %d pauses took at the first try (%d failed first, %d came late)", rounds, failed, late)
	}
	return nil
}

// TestThePauseLinesOfTheCyclesTest: what checkPauseLines accepts and refuses. A pause that took at a later try is whole;
// a pause never confirmed, one confirmed twice, a failure said twice, a failure said while the run is paused, a failure
// with no reason in the launcher's log and a launcher no pause of which takes at once are not.
func TestThePauseLinesOfTheCyclesTest(t *testing.T) {
	const f, p, r = record.GapPauseFailed, record.GapRunPaused, record.GapRunResumed
	for _, tc := range []struct {
		name                 string
		whys                 []string
		rounds, misses, late int
		want                 string // a part of the error, "" for none
	}{
		{"every pause at once", []string{p, r, p, r, p, r}, 3, 0, 0, ""},
		{"two pauses at the second try", []string{f, p, r, f, p, r, p, r}, 3, 2, 0, ""},
		{"a pause at the third try, its failure said once", []string{f, p, r, p, r}, 2, 2, 0, ""},
		{"a late pause", []string{p, r, p, r}, 2, 0, 1, ""},
		{"one cycle, at the second try", []string{f, p, r}, 1, 1, 0, ""},
		{"a pause never confirmed", []string{p, r, f}, 2, 1, 0, "hold 1 whole cycles, want 2"},
		{"a pause never confirmed, then another", []string{f, f, p, r}, 2, 2, 0, "cannot follow"},
		{"a resume with no pause in force", []string{f, r, p, r}, 2, 1, 0, "cannot follow"},
		{"a pause confirmed twice", []string{p, p, r}, 1, 0, 0, "cannot follow"},
		{"a failure said while the run is paused", []string{p, f, r}, 1, 1, 0, "cannot follow"},
		{"a resume that failed", []string{p, record.GapResumeFailed, r}, 1, 0, 0, "cannot follow"},
		{"a pause left in force", []string{p, r, p}, 2, 0, 0, "hold 1 whole cycles, want 2"},
		{"a failure the launcher's log does not explain", []string{f, p, r, p, r}, 2, 0, 0, "reason of only 0"},
		{"no pause at once", []string{f, p, r, p, r}, 2, 1, 1, "not one of 2 pauses"},
	} {
		err := checkPauseLines(tc.whys, tc.rounds, tc.misses, tc.late)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// TestTheCyclesTestToleratesOnlyAMissASlowMachineMakes: the misses pauseCycles accepts. An unconfirmed freeze whose thaw
// took, and a drain timeout on one call waiting for the deputy's reply that is not too old and not the same call twice.
// A failed thaw, a drain on a call at any other stage, a stuck call and anything else are fatal.
func TestTheCyclesTestToleratesOnlyAMissASlowMachineMakes(t *testing.T) {
	line := func(at string, err string) string {
		return `time=` + at + ` level=WARN msg="live controls: the run's pause could not be changed; tried again later" pid=1 run=r-1 pause=true err="` + err + `"`
	}
	drain := func(at, thread, age, stage, since string) string {
		return line(at, "the pause did not freeze: supervisor: received notifications are still unanswered: 1 in flight; oldest: openat of thread "+thread+" for "+age+", "+stage+" for "+since)
	}
	const deputy = "waiting for the deputy's reply"
	for _, tc := range []struct {
		name string
		line string
		want bool
	}{
		{"unconfirmed freeze", line("2026-12-17T19:04:30.254-05:00", "cgroup: "+unconfirmedFreeze+": /sys/fs/cgroup/x/run.scope frozen false after 300ms"), true},
		{"unconfirmed freeze late", line("2026-12-17T19:04:30.254-05:00", "cgroup: "+unconfirmedFreeze+": /sys/fs/cgroup/x/run.scope frozen false after 995ms"), true},
		{"failed thaw", line("2026-12-17T19:04:30.254-05:00", "cgroup: "+unconfirmedFreeze+": /sys/fs/cgroup/x/run.scope frozen false after 300ms; the thaw after it failed too: input/output error"), false},
		{"a drain at the deputy, 795 ms", drain("2026-12-17T23:56:26.090-05:00", "7", "795ms", deputy, "795ms"), true},
		{"a drain at the deputy, at the limit", drain("2026-12-17T23:56:26.090-05:00", "7", "2.8s", deputy, "2.8s"), true},
		{"a drain at the deputy, over the limit", drain("2026-12-17T23:56:26.090-05:00", "7", "2.801s", deputy, "2.8s"), false},
		{"a drain on a call deciding", drain("2026-12-17T23:56:26.090-05:00", "7", "795ms", "deciding", "795ms"), false},
		{"a drain on a call answering", drain("2026-12-17T23:56:26.090-05:00", "7", "795ms", "answering", "795ms"), false},
		{"a drain on a call waiting for the thread's previous line", drain("2026-12-17T23:56:26.090-05:00", "7", "795ms", "waiting for the thread's previous line", "795ms"), false},
		{"a drain with no stage (the old words)", line("2026-12-17T23:56:26.090-05:00", "the pause did not freeze: supervisor: received notifications are still unanswered: 1 in flight; oldest: openat of thread 7 for 701ms"), false},
		{"an earlier thaw undone", line("2026-12-17T23:56:26.090-05:00", "the thaw an earlier attempt could not make is still undone: input/output error"), false},
		{"the run is starting", line("2026-12-17T23:56:26.090-05:00", "the pause did not freeze: the run is still starting"), false},
		{"an unreadable age", drain("2026-12-17T23:56:26.090-05:00", "7", "long", deputy, "1s"), false},
	} {
		var last slowCall
		if ok, why := tolerableMiss(tc.line, &last); ok != tc.want {
			t.Errorf("%s: tolerated = %v (%s), want %v", tc.name, ok, why, tc.want)
		}
	}

	// The same call at the next attempt is stuck (or its count leaked); another call, or the same thread's later one, is not.
	var last slowCall
	first := drain("2026-12-17T23:56:26.090-05:00", "7", "795ms", deputy, "795ms")
	if ok, why := tolerableMiss(first, &last); !ok {
		t.Fatalf("the first drain timeout: %s", why)
	}
	stuck := drain("2026-12-17T23:56:28.000-05:00", "7", "2.705s", deputy, "2.705s") // 1.9 s later: received at the same instant
	if ok, why := tolerableMiss(stuck, &last); ok || !strings.Contains(why, "still unanswered at the next attempt") {
		t.Errorf("the same call twice: tolerated = %v (%s), want refused as stuck", ok, why)
	}
	later := drain("2026-12-17T23:56:29.000-05:00", "7", "900ms", deputy, "900ms")
	if ok, why := tolerableMiss(later, &last); !ok {
		t.Errorf("a later call of the same thread: %s", why)
	}
	other := drain("2026-12-17T23:56:40.000-05:00", "8", "900ms", deputy, "900ms")
	if ok, why := tolerableMiss(other, &last); !ok {
		t.Errorf("another thread's call: %s", why)
	}
	// A refused line leaves the last tolerated call alone.
	before := last
	tolerableMiss(drain("2026-12-17T23:57:00.000-05:00", "9", "795ms", "deciding", "795ms"), &last)
	if last != before {
		t.Errorf("a refused line changed the last call: %v", last)
	}
}
