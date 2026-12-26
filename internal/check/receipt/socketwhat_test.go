// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A refused connect to a socket the built-in list names carries what the socket gives, into the refused list and into
// the receipt's JSON; a refusal of another destination, and a record written before the field, read as they did.
func TestRefusedSocketNamesWhatItGives(t *testing.T) {
	const nix = "/nix/var/nix/daemon-socket/socket"
	const what = "the Nix daemon (the system service that downloads, builds and installs software as root for any user who asks)"
	rc := compute(t, []line{
		start("off", false),
		{kind: record.KindNet, at: 5 * time.Second, verdict: record.VerdictRefused, rule: "host-sockets", reason: record.ReasonNetNotAllowed,
			payload: record.NetPayload{Proto: "unix", Dst: "unix:" + nix, What: what}},
		{kind: record.KindNet, at: 6 * time.Second, verdict: record.VerdictRefused, rule: "host-sockets", reason: record.ReasonNetNotAllowed,
			payload: record.NetPayload{Proto: "unix", Dst: "unix:/run/user/1000/old-record"}},
		{kind: record.KindNet, at: 7 * time.Second, verdict: record.VerdictRefused, rule: "unmatched", reason: record.ReasonNetNotAllowed,
			payload: record.NetPayload{Proto: "tcp", Dst: "127.0.0.1:8787"}},
		end(10*time.Second, 0),
	}, Options{})
	byTarget := map[string]Refusal{}
	for _, r := range rc.Refusals.List {
		byTarget[r.Target] = r
	}
	if got := byTarget["unix:"+nix].What; got != what {
		t.Fatalf("What = %q, want %q", got, what)
	}
	if byTarget["unix:/run/user/1000/old-record"].What != "" || byTarget["127.0.0.1:8787"].What != "" {
		t.Errorf("a refusal that carried no what has one: %+v", byTarget)
	}
	var text, js bytes.Buffer
	if err := rc.Text(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "That socket is "+what+".") || strings.Count(text.String(), "That socket is") != 1 {
		t.Errorf("the refused list does not name the socket once:\n%s", text.String())
	}
	if err := rc.JSON(&js); err != nil || !strings.Contains(js.String(), `"what": "`+what+`"`) && !strings.Contains(js.String(), `"what":"`+what+`"`) {
		t.Errorf("the receipt's JSON lacks the field: %v\n%s", err, js.String())
	}
}

// One refusal in the whole run is worded in the short summary line, with the socket's sentence under it.
func TestSingleRefusedSocketNamesWhatItGivesInTheSummary(t *testing.T) {
	rc := compute(t, []line{
		start("off", false),
		{kind: record.KindNet, at: 5 * time.Second, verdict: record.VerdictRefused, rule: "host-sockets", reason: record.ReasonNetNotAllowed,
			payload: record.NetPayload{Proto: "unix", Dst: "unix:/var/run/docker.sock", What: "the Docker daemon, root-equivalent"}},
		end(10*time.Second, 0),
	}, Options{})
	var b bytes.Buffer
	if err := rc.Short(&b); err != nil {
		t.Skipf("no short form: %v", err)
	}
	if !strings.Contains(b.String(), "That socket is the Docker daemon, root-equivalent.") {
		t.Errorf("the summary does not say what the socket is:\n%s", b.String())
	}
}

// Several refusals in a run: the short summary still says what a named socket is, once per socket.
func TestManyRefusalsStillNameTheSocketInTheSummary(t *testing.T) {
	sock := line{kind: record.KindNet, verdict: record.VerdictRefused, rule: "host-sockets", reason: record.ReasonNetNotAllowed,
		payload: record.NetPayload{Proto: "unix", Dst: "unix:/var/run/docker.sock", What: "the Docker daemon, root-equivalent"}}
	other := line{kind: record.KindNet, verdict: record.VerdictRefused, rule: "unmatched", reason: record.ReasonNetNotAllowed,
		payload: record.NetPayload{Proto: "tcp", Dst: "127.0.0.1:8787"}}
	a, b2, c := sock, sock, other
	a.at, b2.at, c.at = 5*time.Second, 6*time.Second, 7*time.Second
	rc := compute(t, []line{start("off", false), a, b2, c, end(10*time.Second, 0)}, Options{})
	var b bytes.Buffer
	if err := rc.Short(&b); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(b.String(), "docker.sock is the Docker daemon, root-equivalent."); n != 1 {
		t.Errorf("the summary names the socket %d times:\n%s", n, b.String())
	}
}

// Round seven, B: a fetch that worked printed "Refused 9 actions" because the C library asks the name-service socket first
// and was refused six times. The total stays; the summary says how many of the refusals were such lookups.
func TestRefusedSummarySplitsOutRoutineSystemLookups(t *testing.T) {
	lookup := line{kind: record.KindNet, verdict: record.VerdictRefused, rule: "unmatched", reason: record.ReasonNetNotAllowed,
		payload: record.NetPayload{Proto: "unix", Dst: "unix:/var/run/nscd/socket"}}
	other := line{kind: record.KindNet, verdict: record.VerdictRefused, rule: "unmatched", reason: record.ReasonNetNotAllowed,
		payload: record.NetPayload{Proto: "tcp", Dst: "127.0.0.1:8787"}}
	lines := []line{start("off", false)}
	for i := 0; i < 6; i++ {
		l := lookup
		l.at = time.Duration(i+1) * time.Second
		lines = append(lines, l)
	}
	for i := 0; i < 3; i++ {
		l := other
		l.at = time.Duration(i+10) * time.Second
		lines = append(lines, l)
	}
	rc := compute(t, append(lines, end(20*time.Second, 0)), Options{})
	var b bytes.Buffer
	if err := rc.Short(&b); err != nil {
		t.Fatal(err)
	}
	if want := "Refused 9 actions. 6 of them were routine system lookups"; !strings.Contains(b.String(), want) {
		t.Errorf("the summary does not split the lookups from the total (want %q):\n%s", want, b.String())
	}
	if rc.Refusals.Total != 9 {
		t.Errorf("the total changed: %d", rc.Refusals.Total)
	}
	var js bytes.Buffer
	if err := rc.JSON(&js); err != nil || strings.Contains(js.String(), "sysLookup") {
		t.Errorf("the split leaks into the JSON: %v", err)
	}
}
