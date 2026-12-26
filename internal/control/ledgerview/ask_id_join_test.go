// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"fmt"
	"strings"
	"testing"
)

// twoAsksInFlight is a run of one process asked two questions under one rule, both answered before either line is
// written, the second one's line first: the position guess (the first action of the process after an answer) links the
// first ask to the second one's line.
func twoAsksInFlight(t *testing.T, minor int, withIDs bool) (*xrun, map[string]uint64) {
	t.Helper()
	x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-askid1")
	seqs := map[string]uint64{}
	id := func(name string) string {
		if !withIDs {
			return ""
		}
		return fmt.Sprintf(`,"ask_id":"%s"`, name)
	}
	seqs["start"] = x.add(100, fmt.Sprintf(`"kind":"run_start","source":"supervisor","command":["agent"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"launcher_uid":1000,"launcher_user":"alice","record_minor":%d`, minor))
	seqs["exec"] = x.exec(410, 8, "100/5", false, "cat")
	seqs["askA"] = x.add(410, `"kind":"ask","source":"supervisor","ask_id":"q-a","ask_rule":"fs.ask_read[./c/]","hold":"open","op":"read","target":"/home/u/proj/c/a.md"`)
	seqs["askB"] = x.add(410, `"kind":"ask","source":"supervisor","ask_id":"q-b","ask_rule":"fs.ask_read[./c/]","hold":"open","op":"read","target":"/home/u/proj/c/b.md"`)
	seqs["answerA"] = x.add(410, `"kind":"answer","source":"supervisor","after_s":1,"approved":true,"ask_id":"q-a","ask_rule":"fs.ask_read[./c/]","by":"uid:1000 pid:77","op":"read","target":"/home/u/proj/c/a.md"`)
	seqs["answerB"] = x.add(410, `"kind":"answer","source":"supervisor","after_s":1,"approved":false,"answer_reason":"ask-denied","ask_id":"q-b","ask_rule":"fs.ask_read[./c/]","by":"uid:1000 pid:77","op":"read","target":"/home/u/proj/c/b.md"`)
	seqs["lineB"] = x.add(410, `"kind":"fs","source":"supervisor","rule":"fs.ask_read[./c/]","verdict":"refused","authority":"human","reason":"ask-denied","op":"open","flags":0,"path":"/home/u/proj/c/b.md","errno":13`+id("q-b"))
	seqs["lineA"] = x.add(410, `"kind":"fs","source":"supervisor","rule":"fs.ask_read[./c/]","verdict":"allow","authority":"human","op":"open","flags":0,"path":"/home/u/proj/c/a.md","operation_completed":true,"fd_delivered":true,"syscall_ret":3`+id("q-a"))
	return x, seqs
}

// TestAnAskIsJoinedToItsLineByID: in a ledger of record revision 43 each ask finds the line that names it, whatever order
// the answers and the lines came in, and the join is not a guess; in a ledger of 42 the position guess stands and the view
// says it is one, wrong here for the first ask, which is exactly what the id removes.
func TestAnAskIsJoinedToItsLineByID(t *testing.T) {
	x, seqs := twoAsksInFlight(t, 43, true)
	r := x.write(t)
	for ask, line := range map[string]string{"askA": "lineA", "askB": "lineB"} {
		lv, err := Explain(x.root, r, seqs[ask])
		if err != nil {
			t.Fatal(err)
		}
		a := lv.Ask
		if a == nil || len(a.ConsequenceSeqs) != 1 || a.ConsequenceSeqs[0] != seqs[line] || a.ConsequenceGuessed {
			t.Errorf("%s: ask %+v, want the line %s (#%d), not guessed", ask, a, line, seqs[line])
		}
		// The line itself names its ask too.
		lv, err = Explain(x.root, r, seqs[line])
		if err != nil || lv.Ask == nil || lv.Ask.AskSeq != seqs[ask] {
			t.Errorf("%s: its line's ask %+v, %v", line, lv.Ask, err)
		}
	}

	old, oldSeqs := twoAsksInFlight(t, 42, false)
	or := old.write(t)
	lv, err := Explain(old.root, or, oldSeqs["askA"])
	if err != nil {
		t.Fatal(err)
	}
	if a := lv.Ask; a == nil || !a.ConsequenceGuessed || len(a.ConsequenceSeqs) != 1 || a.ConsequenceSeqs[0] != oldSeqs["lineB"] {
		t.Errorf("a ledger of 42 reads as before and says it is a guess: %+v (the guess is line B's #%d)", a, oldSeqs["lineB"])
	}
}

// TestALedgerWithIDsNeverGuesses: an ask of a revision-43 ledger whose answer was followed by no line that names it (the
// operation never completed) has no consequence, where an older ledger would take the next line of the process for it.
func TestALedgerWithIDsNeverGuesses(t *testing.T) {
	x, seqs := twoAsksInFlight(t, 43, true)
	x.lines = x.lines[:len(x.lines)-1] // line A was never written
	x.ids = x.ids[:len(x.ids)-1]
	r := x.write(t)
	lv, err := Explain(x.root, r, seqs["askA"])
	if err != nil {
		t.Fatal(err)
	}
	if a := lv.Ask; a == nil || len(a.ConsequenceSeqs) != 0 {
		t.Errorf("ask A has consequences %v, want none: line B names ask B", a)
	}
	if !strings.Contains(fmt.Sprint(seqs), "lineB") {
		t.Fatal("test setup")
	}
}

// TestAnAnsweredAskWithNoLineSaysSo: in a ledger of revision 43 an answered ask that no line names (the outcome of its kind is
// not written on a line) says "no outcome line", where it used to look like an ask not yet answered; a 42 ledger keeps its words.
func TestAnAnsweredAskWithNoLineSaysSo(t *testing.T) {
	for _, tc := range []struct {
		minor int
		want  bool
	}{{43, true}, {42, false}} {
		x, seqs := twoAsksInFlight(t, tc.minor, tc.minor == 43)
		x.lines = x.lines[:len(x.lines)-2] // neither consequence line was written
		x.ids = x.ids[:len(x.ids)-2]
		r := x.write(t)
		lv, err := Explain(x.root, r, seqs["askA"])
		if err != nil {
			t.Fatal(err)
		}
		if a := lv.Ask; a == nil || a.NoOutcomeLine != tc.want || len(a.ConsequenceSeqs) != 0 {
			t.Errorf("at %d: %+v, want NoOutcomeLine %t", tc.minor, a, tc.want)
		}
	}
}

// TestAnApprovedModelRequestIsJoinedByItsRequestLine: the ssl_request line of a model request a person approved names the ask
// (revision 43), so the ask finds it and is not reported as an answer with no line for its outcome; the two requests held
// at once and answered in the other order each find their own.
func TestAnApprovedModelRequestIsJoinedByItsRequestLine(t *testing.T) {
	x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-askid2")
	seqs := map[string]uint64{}
	seqs["start"] = x.add(100, `"kind":"run_start","source":"supervisor","command":["agent"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"launcher_uid":1000,"launcher_user":"alice","record_minor":43`)
	for _, n := range []string{"a", "b"} {
		seqs["ask"+n] = x.add(410, `"kind":"ask","source":"forwarder","ask_id":"q-`+n+`","ask_rule":"net.ask[api.example:443]","hold":"request","op":"http_request","target":"api.example:443 POST /v1/messages"`)
	}
	for _, n := range []string{"b", "a"} {
		seqs["answer"+n] = x.add(410, `"kind":"answer","source":"forwarder","after_s":1,"approved":true,"ask_id":"q-`+n+`","ask_rule":"net.ask[api.example:443]","by":"uid:1000 pid:77","op":"http_request","target":"api.example:443 POST /v1/messages"`)
	}
	for _, n := range []string{"b", "a"} {
		seqs["req"+n] = x.add(410, `"kind":"ssl_request","source":"forwarder","ask_id":"q-`+n+`","endpoint":"anthropic","host":"api.example","method":"POST","path":"/v1/messages","size":1`)
	}
	r := x.write(t)
	for _, n := range []string{"a", "b"} {
		lv, err := Explain(x.root, r, seqs["ask"+n])
		if err != nil {
			t.Fatal(err)
		}
		if a := lv.Ask; a == nil || a.NoOutcomeLine || a.ConsequenceGuessed || len(a.ConsequenceSeqs) != 1 || a.ConsequenceSeqs[0] != seqs["req"+n] {
			t.Errorf("ask %s: %+v, want the request line #%d", n, a, seqs["req"+n])
		}
	}
}

// TestNoOutcomeWhyIsTakenFromTheRecord: an answered ask with no outcome line gives a cause only when the record shows one:
// the run's start line says record: off, the answer is the broker's at the run's end, or an approved operation (not a model
// request, whose missing line may be a record from before the request line named its ask) never wrote a line.
func TestNoOutcomeWhyIsTakenFromTheRecord(t *testing.T) {
	for _, tc := range []struct {
		name, caps, by, op string
		approved           bool
		want               string
	}{
		{"record off", `,"capabilities":{"record.exec_open_connect":false,"record.reads_mmap_chmod":false,"log.allowed":false}`, "uid:1000 pid:77", "read", true, NoOutcomeRecordOff},
		{"record summary", `,"capabilities":{"record.exec_open_connect":true}`, "uid:1000 pid:77", "read", true, NoOutcomeNotRun},
		{"no capability line", ``, "uid:1000 pid:77", "read", true, NoOutcomeNotRun},
		{"the run ended", ``, "shutdown", "read", false, NoOutcomeRunEnded},
		{"an approved model request", ``, "uid:1000 pid:77", "http_request", true, ""},
		{"a denial", ``, "uid:1000 pid:77", "read", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-askid3")
			x.add(100, `"kind":"run_start","source":"supervisor","command":["agent"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"launcher_uid":1000,"launcher_user":"alice","record_minor":43`+tc.caps)
			ask := x.add(410, fmt.Sprintf(`"kind":"ask","source":"supervisor","ask_id":"q-a","ask_rule":"fs.ask_read[./c/]","hold":"open","op":"%s","target":"/home/u/proj/c/a.md"`, tc.op))
			x.add(410, fmt.Sprintf(`"kind":"answer","source":"supervisor","after_s":1,"approved":%t,"ask_id":"q-a","ask_rule":"fs.ask_read[./c/]","by":"%s","op":"%s","target":"/home/u/proj/c/a.md"`, tc.approved, tc.by, tc.op))
			r := x.write(t)
			lv, err := Explain(x.root, r, ask)
			if err != nil {
				t.Fatal(err)
			}
			if a := lv.Ask; a == nil || !a.NoOutcomeLine || a.NoOutcomeWhy != tc.want {
				t.Errorf("ask %+v, want no outcome line because %q", a, tc.want)
			}
		})
	}
}

// TestACoveredCreateNamesTheQuestionAboutTheRemoval: one yes let a program remove a file and write it anew, so the question
// lists both lines, and the page of either shows that question, with the two things its answer covered.
func TestACoveredCreateNamesTheQuestionAboutTheRemoval(t *testing.T) {
	const rest = `"source":"supervisor","ask_id":"q-r","ask_rule":"fs.ask[./out/]","op":"unlink","target":"/home/u/proj/out/a.md"`
	const line = `"kind":"fs","source":"supervisor","rule":"fs.ask[./out/]","verdict":"allow","authority":"human","ask_id":"q-r","path":"/home/u/proj/out/a.md","operation_completed":true`
	x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-askid5")
	x.add(100, `"kind":"run_start","source":"supervisor","command":["agent"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"launcher_uid":1000,"launcher_user":"alice","record_minor":43`)
	ask := x.add(410, `"kind":"ask","hold":"mutation","covers_create":true,`+rest)
	x.add(410, `"kind":"answer","after_s":1,"approved":true,"by":"uid:1000 pid:77",`+rest)
	removal := x.add(410, line+`,"op":"unlink","syscall_ret":0`)
	create := x.add(410, line+`,"op":"open","flags":193,"fd_delivered":true,"syscall_ret":3`)
	r := x.write(t)
	for _, seq := range []uint64{ask, removal, create} {
		lv, err := Explain(x.root, r, seq)
		if err != nil {
			t.Fatal(err)
		}
		a := lv.Ask
		if a == nil || a.AskSeq != ask || !a.CoversCreate || a.ConsequenceGuessed || fmt.Sprint(a.ConsequenceSeqs) != fmt.Sprint([]uint64{removal, create}) || a.MoreConsequences != 0 {
			t.Errorf("line #%d: %+v, want the question #%d with both lines", seq, a, ask)
		}
	}
}

// TestOneApprovalListsABoundedNumberOfLines: a socket approved once can send thousands of datagrams, each naming the ask. The
// ask lists the first lines it decided and counts the rest, on its own page and on the page of every one of those lines, so a
// page does not grow with the datagrams.
func TestOneApprovalListsABoundedNumberOfLines(t *testing.T) {
	x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-askid4")
	x.add(100, `"kind":"run_start","source":"supervisor","command":["agent"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"launcher_uid":1000,"launcher_user":"alice","record_minor":43`)
	ask := x.add(410, `"kind":"ask","source":"supervisor","ask_id":"q-udp","ask_rule":"net.ask[udp://192.0.2.1:53]","hold":"connect","op":"send","target":"udp://192.0.2.1:53"`)
	x.add(410, `"kind":"answer","source":"supervisor","after_s":1,"approved":true,"ask_id":"q-udp","ask_rule":"net.ask[udp://192.0.2.1:53]","by":"uid:1000 pid:77","op":"send","target":"udp://192.0.2.1:53"`)
	const n = 1000
	var last uint64
	for range n {
		last = x.add(410, `"kind":"net","source":"seccomp","rule":"net.ask[udp://192.0.2.1:53]","verdict":"allow","authority":"human","op":"send","proto":"udp","dst":"192.0.2.1:53","ask_id":"q-udp"`)
	}
	r := x.write(t)
	for _, seq := range []uint64{ask, last} {
		lv, err := Explain(x.root, r, seq)
		if err != nil {
			t.Fatal(err)
		}
		a := lv.Ask
		if a == nil || len(a.ConsequenceSeqs) != MaxConsequenceLinks || a.MoreConsequences != n-MaxConsequenceLinks {
			t.Fatalf("line #%d: %+v, want %d listed and %d more", seq, a, MaxConsequenceLinks, n-MaxConsequenceLinks)
		}
	}
}
