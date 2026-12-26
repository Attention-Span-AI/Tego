// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"
	"time"
)

const (
	refNoLine = "r-aaaaaaaa-0000000000071-gapnrf" // tier landlock, reason.reads off: a refused read leaves no line, none refused
	refKept   = "r-aaaaaaaa-0000000000072-gapkpt" // tier landlock, every read recorded, none refused
	refSeen   = "r-aaaaaaaa-0000000000073-gapsee" // tier cgroup, one connection refused
)

// refusalWordsRoot holds the runs a page of every run counts: noLine always, kept and seen when asked for.
func refusalWordsRoot(t *testing.T, kept, seen bool) string {
	t.Helper()
	root := t.TempDir()
	t0 := time.Date(2026, 10, 25, 11, 30, 0, 0, time.UTC) // half an hour before the test server's clock
	end := func(run string, seq int, s int) string {
		return line(run, "worker", seq, t0.Add(time.Duration(s)*time.Second), "run_end", `"reason":"exit","exit_code":0`)
	}
	finishRun(t, root, refNoLine,
		line(refNoLine, "worker", 0, t0, "run_start", `"tier":"landlock","command":["python3","worker.py"],"cwd":"/w/proj","capabilities":{"record.reads_mmap_chmod":false},"reads_notified":{"notified":false,"why":"reason-off"}`),
		end(refNoLine, 1, 9))
	if kept {
		finishRun(t, root, refKept,
			line(refKept, "worker", 0, t0.Add(20*time.Second), "run_start", `"tier":"landlock","command":["python3","worker.py"],"cwd":"/w/proj","capabilities":{"record.reads_mmap_chmod":true},"reads_notified":{"notified":true,"why":"record-full"}`),
			end(refKept, 1, 29))
	}
	if seen {
		finishRun(t, root, refSeen,
			line(refSeen, "worker", 0, t0.Add(40*time.Second), "run_start", `"tier":"cgroup","command":["worker"],"cwd":"/w/proj","capabilities":{"record.reads_mmap_chmod":true},"reads_notified":{"notified":true,"why":"record-full"}`),
			line(refSeen, "worker", 1, t0.Add(41*time.Second), "refused", `"rule":"exec.deny[0]","reason":"exec-not-allowed","op":"exec","target":"/usr/bin/curl"`),
			end(refSeen, 2, 49))
	}
	return root
}

// The words every page of every run reads from receipt.RefusedSentenceRuns, as they stand now.
const (
	noneWords = "No recorded action was refused; one run does not record refused reads (see Sensitive files read)."
	someWords = "One run does not record refused reads, so a read it refused is not counted (see Sensitive files read)."
)

// TestPagesOfEveryRunNeverSayNothingRefusedPastAnUnrecordedRead is GAPS C60 (b): a run at the first tier whose
// reason.reads is off refuses a deny_read without a line, so a page that adds up every run cannot say "Nothing
// refused". The run page and receipt say it already; Detections and Refusals by hour did not.
func TestPagesOfEveryRunNeverSayNothingRefusedPastAnUnrecordedRead(t *testing.T) {
	s := newServer(t, refusalWordsRoot(t, false, false))
	c := login(t, s)
	det := get(t, s, c, "/detections")
	if strings.Contains(det, "Nothing refused") || !strings.Contains(det, noneWords) {
		t.Errorf("Detections for a run whose refused reads leave no line:\n%s", det[strings.Index(det, `id="h-dt"`):])
	}
	hrs := get(t, s, c, "/refusals")
	if strings.Contains(hrs, "Nothing was refused in this period") || !strings.Contains(hrs, noneWords) {
		t.Errorf("Refusals by hour for a run whose refused reads leave no line:\n%s", hrs[strings.Index(hrs, `class="hours-page"`):])
	}
	if ov := get(t, s, c, "/"); !strings.Contains(ov, noneWords) {
		t.Errorf("the Overview's refusal counts do not say a run's refused reads leave no line:\n%s", ov)
	}
}

// TestPagesOfEveryRunKeepTheirWordsWhenEveryReadIsRecorded: the sentence belongs only where a refused read can be
// missing; a machine whose runs all record them keeps "Nothing refused".
func TestPagesOfEveryRunKeepTheirWordsWhenEveryReadIsRecorded(t *testing.T) {
	root := t.TempDir()
	t0 := time.Date(2026, 10, 25, 11, 30, 0, 0, time.UTC) // half an hour before the test server's clock
	finishRun(t, root, refKept,
		line(refKept, "worker", 0, t0, "run_start", `"tier":"landlock","command":["python3","worker.py"],"cwd":"/w/proj","capabilities":{"record.reads_mmap_chmod":true},"reads_notified":{"notified":true,"why":"record-full"}`),
		line(refKept, "worker", 1, t0.Add(9*time.Second), "run_end", `"reason":"exit","exit_code":0`))
	s := newServer(t, root)
	c := login(t, s)
	if det := get(t, s, c, "/detections"); !strings.Contains(det, "Nothing refused") || strings.Contains(det, "does not record refused reads") {
		t.Errorf("Detections lost its words:\n%s", det[strings.Index(det, `id="h-dt"`):])
	}
	if hrs := get(t, s, c, "/refusals"); !strings.Contains(hrs, "Nothing was refused in this period") || strings.Contains(hrs, "does not record refused reads") {
		t.Errorf("Refusals by hour lost its words")
	}
}

// TestDetectionsWithRefusalsStillSaysARefusedReadIsMissing: the list is the recorded refusals; beside it a run whose
// refused reads leave no line says they are not counted.
func TestDetectionsWithRefusalsStillSaysARefusedReadIsMissing(t *testing.T) {
	s := newServer(t, refusalWordsRoot(t, true, true))
	c := login(t, s)
	for _, p := range []string{"/detections", "/refusals"} {
		if body := get(t, s, c, p); !strings.Contains(body, someWords) {
			t.Errorf("%s lists a refusal and does not say another run's refused reads are not counted", p)
		}
	}
}
