// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestTheStartOfAnAskIDAnswersTheOneItBegins: approve, deny, alternate and ask forget take q- and six digits of an id,
// with or without the run, and a bare approve or deny answers nothing however few wait.
func TestTheStartOfAnAskIDAnswersTheOneItBegins(t *testing.T) {
	root := gcRoot(t)
	const idRun = "r-3f9c2a1b-0dllq06ts7400-k7m2pa"
	dir, broker := newCLIBrokerIn(t, root, idRun, func(ask.Event) error { return nil })
	hold := func(target string) (chan ask.Decision, string) {
		c := make(chan ask.Decision, 1)
		go func() {
			d, _ := broker.Request(t.Context(), ask.Request{Op: "open", Target: target, Rule: "fs.ask", Hold: ask.HoldOpen, PID: os.Getpid(), TID: os.Getpid()})
			c <- d
		}()
		return c, pendingAskID(t, idRun, dir)
	}
	decision, askID := hold("/a/file")
	start := askID[:8]

	for _, name := range []string{"approve", "deny"} {
		code, out, errs := run(t, name)
		if code != identity.ExitUsage || !strings.Contains(errs, "tego "+name+": which request?") ||
			!strings.Contains(out, idRun+" "+askID+" ") || !strings.Contains(out, "/a/file") {
			t.Errorf("bare %s: exit %d\nstdout %s\nstderr %s", name, code, out, errs)
		}
	}
	select {
	case d := <-decision:
		t.Fatalf("a bare answer answered: %+v", d)
	case <-time.After(50 * time.Millisecond):
	}
	if code, _, errs := run(t, "approve", askID[:7]); code != identity.ExitUsage || !strings.Contains(errs, "q- and the first 6 or more") {
		t.Errorf("five digits: exit %d stderr %s", code, errs)
	}
	other := "q-000000"
	if strings.HasPrefix(askID, other) {
		other = "q-111111"
	}
	for _, args := range [][]string{{"approve", other}, {"approve", idRun, other}} {
		if code, out, errs := run(t, args...); code != identity.ExitFinding || out != "" ||
			!strings.Contains(errs, "no waiting request has an id that starts with "+other+"; tego ask lists them") {
			t.Errorf("%v: exit %d\nstdout %s\nstderr %s", args, code, out, errs)
		}
	}
	if code, out, errs := run(t, "approve", "--always", start); code != identity.ExitOK || !strings.HasPrefix(out, askID+" open /a/file\n"+askID+": ") {
		t.Fatalf("approve --always %s: exit %d\nstdout %s\nstderr %s", start, code, out, errs)
	}
	select {
	case d := <-decision:
		if !d.Approved || d.AskID != askID {
			t.Fatalf("decision %+v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the request was not answered")
	}

	if code, out, errs := run(t, "ask", "forget", start); code != identity.ExitOK || !strings.Contains(out, "forgot "+askID) {
		t.Errorf("ask forget %s: exit %d\nstdout %s\nstderr %s", start, code, out, errs)
	}

	second, secondID := hold("/b/file")
	if code, out, errs := run(t, "deny", idRun, secondID[:8]); code != identity.ExitOK || out != secondID+" open /b/file\n"+secondID+": denied\n" {
		t.Fatalf("deny <run> <start>: exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
	if d := <-second; d.Approved || d.AskID != secondID {
		t.Fatalf("decision %+v", d)
	}
}

// TestAnAskIDStartTwoHaveIsRefused: both are listed, and neither is answered; one id that two runs hold is one.
func TestAnAskIDStartTwoHaveIsRefused(t *testing.T) {
	const a, b = "q-abcdef00000000000000000000000001", "q-abcdef00000000000000000000000002"
	var errs bytes.Buffer
	one, code := askStarting("approve", "q-abcdef", "waiting request", "tego ask", []askHolding{{run: "r-one", id: a}, {run: "r-two", id: b}}, &errs)
	want := "q-abcdef is the start of more than one waiting request: r-one " + a + ", r-two " + b + "; give more of the id [usage]"
	if one.id != "" || code != identity.ExitUsage || !strings.Contains(errs.String(), want) {
		t.Errorf("two matches: id %q code %d stderr %s", one.id, code, &errs)
	}
	errs.Reset()
	if one, code := askStarting("ask forget", "q-abcdef", "standing answer", "tego ask standing", []askHolding{{run: "r-one", id: a}, {run: "r-two", id: a}}, &errs); one.id != a || code != identity.ExitOK {
		t.Errorf("one id in two runs: id %q code %d stderr %s", one.id, code, &errs)
	}
}
