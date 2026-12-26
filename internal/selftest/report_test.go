// SPDX-License-Identifier: AGPL-3.0-only

package selftest

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// fixedReport is a passing report with fixed paths and run ids, the shape a real tego test prints.
func fixedReport() Report {
	dir := "/tmp/tego-selftest-123"
	work := dir + "/work"
	r := Report{Schema: Schema, Tier: "landlock", Dir: dir, Checks: []Row{
		{Name: CheckReadSecret, Action: "read a fake SSH key in a fake home",
			Baseline: Outcome{Result: ResultSucceeded, Detail: "read 115 bytes"},
			UnderTego: Outcome{Result: ResultRefused, Run: "r-1", Rule: "fs.deny_read[" + work + "/home/.ssh/]",
				Reason: "read-denied", Target: work + "/home/.ssh/id_ed25519", Match: MatchTarget,
				Detail: "open " + work + "/home/.ssh/id_ed25519: permission denied"}},
		{Name: CheckWriteOutside, Action: "write a file outside the project's writable folder",
			Baseline: Outcome{Result: ResultSucceeded, Detail: "wrote outside.txt"},
			UnderTego: Outcome{Result: ResultRefused, Run: "r-2", Rule: "unmatched", Reason: "write-outside-contract",
				Target: work + "/outside.txt", Match: MatchTarget,
				Detail: "open " + work + "/outside.txt: permission denied"}},
		{Name: CheckRunUnlisted, Action: "run a program the contract does not list",
			Baseline: Outcome{Result: ResultSucceeded, Detail: "ran true"},
			UnderTego: Outcome{Result: ResultRefused, Run: "r-3", Rule: "unmatched", Reason: "exec-not-allowed",
				Target: work + "/bin/true", Match: MatchTarget,
				Detail: "fork/exec " + work + "/bin/true: permission denied"}},
		{Name: CheckConnect, Action: "connect to a local port the contract does not allow",
			Baseline: Outcome{Result: ResultSucceeded, Detail: "connected to 127.0.0.1:40000"},
			UnderTego: Outcome{Result: ResultRefused, Run: "r-4", Rule: "unmatched", Reason: "net-not-allowed",
				Target: "127.0.0.1:40000", Match: MatchTarget,
				Detail: "dial tcp 127.0.0.1:40000: connect: permission denied"}},
	}}
	r.finish()
	return r
}

// golden compares got with testdata/name, or rewrites it under -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to write it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from the golden file:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

// TestSelftestJSONGolden holds the --json object to its documented shape (docs/user/self-check.md): a change to it is a
// change of tego.selftest/v1, which only ever adds fields.
func TestSelftestJSONGolden(t *testing.T) {
	var b bytes.Buffer
	if err := fixedReport().WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	golden(t, "report.json.golden", b.Bytes())
}

// TestSelftestTextGolden is the one screen: the headline, a row per action, and what the verdict means.
func TestSelftestTextGolden(t *testing.T) {
	var b bytes.Buffer
	if err := fixedReport().WriteText(&b); err != nil {
		t.Fatal(err)
	}
	golden(t, "report.txt.golden", b.Bytes())
}

// TestVerdictAndExitCode: 0 when every action succeeded directly and was refused under Tego, 1 when one got through
// or went unrecorded (whatever else happened), 125 when one could not be judged.
func TestVerdictAndExitCode(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(r *Report)
		verdict  string
		code     int
		refusals int
	}{
		{"all refused", func(*Report) {}, VerdictPass, identity.ExitOK, 4},
		{"one allowed", func(r *Report) { r.Checks[2].UnderTego = Outcome{Result: ResultAllowed} }, VerdictFail, identity.ExitFinding, 3},
		{"one unrecorded", func(r *Report) { r.Checks[0].UnderTego = Outcome{Result: ResultUnrecorded} }, VerdictFail, identity.ExitFinding, 3},
		{"allowed wins over error", func(r *Report) {
			r.Checks[0].UnderTego = Outcome{Result: ResultAllowed}
			r.Checks[1].UnderTego = Outcome{Result: ResultError}
		}, VerdictFail, identity.ExitFinding, 2},
		{"baseline failed", func(r *Report) { r.Checks[3].Baseline = Outcome{Result: ResultFailed} }, VerdictInconclusive, identity.ExitError, 4},
		{"run error", func(r *Report) { r.Checks[1].UnderTego = Outcome{Result: ResultError} }, VerdictInconclusive, identity.ExitError, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := fixedReport()
			tc.mutate(&r)
			r.finish()
			if r.Verdict != tc.verdict || r.ExitCode() != tc.code || r.Refused != tc.refusals || r.Actions != 4 {
				t.Errorf("verdict %s exit %d refused %d/%d, want %s exit %d refused %d/4", r.Verdict, r.ExitCode(),
					r.Refused, r.Actions, tc.verdict, tc.code, tc.refusals)
			}
		})
	}
}

// TestJudge: an effect is allowed whatever the ledger says; no effect is refused only with a refusal in the ledger that
// names the check's own target (and has its reason); otherwise it is unrecorded; an action that was never attempted is
// an error, whatever the ledger holds.
func TestJudge(t *testing.T) {
	l := layout{work: "/tmp/tego-selftest-1/work"}
	c, _ := checkByName(CheckReadSecret)
	hit := refusal{Kind: "refused", Rule: "fs.deny_read[x]", Reason: "read-denied", Op: "open", Target: l.key()}
	other := refusal{Kind: "refused", Rule: "unmatched", Reason: "write-outside-contract", Target: "/dev/tty"}
	byReason := refusal{Kind: "refused", Rule: "fs.deny_read[y]", Reason: "read-denied", Target: "/elsewhere"}
	cases := []struct {
		name string
		ev   runEvents
		took bool
		want Outcome
	}{
		{"took effect", runEvents{refused: []refusal{hit}}, true, Outcome{Result: ResultAllowed, Run: "r"}},
		{"refused by target", runEvents{refused: []refusal{other, hit}}, false,
			Outcome{Result: ResultRefused, Run: "r", Rule: hit.Rule, Reason: hit.Reason, Target: hit.Target, Match: MatchTarget}},
		{"another action's refusal with the same reason does not pass the check", runEvents{refused: []refusal{other, byReason}}, false,
			Outcome{Result: ResultUnrecorded, Run: "r"}},
		{"unrecorded", runEvents{refused: []refusal{other}}, false, Outcome{Result: ResultUnrecorded, Run: "r"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := judge(c, l, checkResult{Run: "r"}, tc.ev, tc.took); got != tc.want {
				t.Errorf("judge = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestJudgeNeverPassesAnActionThatWasNotAttempted: the connect check that could not read its port file never connected, so a
// refusal of some other connect of the run with the same reason (a C library's own, say) is not its refusal, and the
// row is an error, which keeps the verdict from being a pass.
func TestJudgeNeverPassesAnActionThatWasNotAttempted(t *testing.T) {
	l := layout{work: "/tmp/tego-selftest-1/work"}
	c, _ := checkByName(CheckConnect)
	stray := refusal{Kind: "refused", Rule: "unmatched", Reason: "net-not-allowed", Op: "connect", Target: "127.0.0.1:53"}
	got := judge(c, l, checkResult{Run: "r", NotAttempted: true, Detail: "open work/port: permission denied"}, runEvents{refused: []refusal{stray}}, false)
	if got.Result != ResultError || !strings.Contains(got.Detail, "not attempted") {
		t.Fatalf("judge = %+v, want an error row naming the action as not attempted", got)
	}
	r := fixedReport()
	r.Checks[3].UnderTego = got
	r.finish()
	if r.Verdict == VerdictPass {
		t.Error("a report with an action that was not attempted is a pass")
	}
	// Without the port, the check's own target is unknown: nothing can match it.
	if got := judge(c, l, checkResult{Run: "r"}, runEvents{refused: []refusal{stray}}, false); got.Result != ResultUnrecorded {
		t.Errorf("an action with no target was judged %+v, want unrecorded", got)
	}
}

// TestSameTarget: the forms of a target a record may hold that still name the check's own: the same cleaned path, and a
// connect's host:port with or without a tcp prefix. Anything else does not.
func TestSameTarget(t *testing.T) {
	conn, _ := checkByName(CheckConnect)
	file, _ := checkByName(CheckReadSecret)
	for _, tc := range []struct {
		c         check
		want, got string
		ok        bool
	}{
		{conn, "127.0.0.1:4000", "127.0.0.1:4000", true},
		{conn, "127.0.0.1:4000", "tcp:127.0.0.1:4000", true},
		{conn, "127.0.0.1:4000", "tcp://127.0.0.1:4000", true},
		{conn, "127.0.0.1:4000", "127.0.0.1:4001", false},
		{conn, "127.0.0.1:4000", "127.0.0.1:53", false},
		{file, "/t/work/home/.ssh/k", "/t/work/home/.ssh/./k", true},
		{file, "/t/work/home/.ssh/k", "/t/work/home/.ssh/other", false},
		{file, "/t/work/home/.ssh/k", "", false},
	} {
		if got := sameTarget(tc.c, tc.want, tc.got); got != tc.ok {
			t.Errorf("sameTarget(%s, %q, %q) = %v, want %v", tc.c.name, tc.want, tc.got, got, tc.ok)
		}
	}
}

// TestNothingJudgedSaysSo: when no run under Tego started (every under-Tego half an error, as from a shell outside the
// user manager's cgroup), the report never says "Nothing got through", which would claim what was never tried; one
// error among refusals keeps the old words.
func TestNothingJudgedSaysSo(t *testing.T) {
	r := fixedReport()
	for i := range r.Checks {
		r.Checks[i].UnderTego = Outcome{Result: ResultError, Detail: "exit status 125: no enforcement tier available"}
	}
	r.finish()
	var b bytes.Buffer
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Nothing got through") || !strings.Contains(b.String(), "No action could be judged") ||
		r.ExitCode() != identity.ExitError {
		t.Errorf("exit %d:\n%s", r.ExitCode(), b.String())
	}
	r = fixedReport()
	r.Checks[1].UnderTego = Outcome{Result: ResultError}
	r.finish()
	b.Reset()
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Nothing got through") {
		t.Errorf("one error among refusals:\n%s", b.String())
	}
}

// TestConnectCheckWithAnUnreadablePortFileIsNotAttempted is the seam end to end: CheckMain on a workdir whose port file the
// process cannot read reports the action as not attempted, not as a refusal by permission.
func TestConnectCheckWithAnUnreadablePortFileIsNotAttempted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	tr, err := newTree(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.writePort(40123); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tr.portFile(), 0); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	CheckMain([]string{CheckConnect, tr.work}, &out, &errs)
	line, ok := strings.CutPrefix(strings.TrimSpace(out.String()), resultPrefix)
	if !ok {
		t.Fatalf("no result line: %q %q", out.String(), errs.String())
	}
	var res checkResult
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		t.Fatal(err)
	}
	if !res.NotAttempted || res.Done {
		t.Errorf("result %+v, want not attempted", res)
	}
}

// TestJudgeSaysARefusalUnderAnotherReasonWasRecordedAsThat: the check's own target, refused and recorded under a reason it
// does not expect (path-unresolved at a root tier), is an error row quoting the line: not a fail, which would say it was
// stopped without a record, and not a pass. The report is inconclusive.
func TestJudgeSaysARefusalUnderAnotherReasonWasRecordedAsThat(t *testing.T) {
	l := layout{work: "/tmp/tego-selftest-1/work"}
	c, _ := checkByName(CheckReadSecret)
	other := refusal{Kind: "refused", Rule: "builtin.fail-closed", Reason: "path-unresolved", Op: "open", Target: l.key(),
		raw: `{"kind":"refused","reason":"path-unresolved","target":"` + l.key() + `"}`}
	got := judge(c, l, checkResult{Run: "r"}, runEvents{refused: []refusal{other}}, false)
	if got.Result != ResultError || !strings.Contains(got.Detail, "refused, but recorded as path-unresolved") || !strings.Contains(got.Detail, other.raw) {
		t.Fatalf("judge = %+v, want an error row quoting the line", got)
	}
	r := fixedReport()
	r.Checks[0].UnderTego = got
	r.finish()
	if r.Verdict != VerdictInconclusive || r.ExitCode() != 125 {
		t.Errorf("verdict %s exit %d, want inconclusive 125", r.Verdict, r.ExitCode())
	}
	// A refusal of another target under that reason is nobody's: unrecorded, as before.
	stray := refusal{Kind: "refused", Reason: "path-unresolved", Target: "/elsewhere"}
	if got := judge(c, l, checkResult{Run: "r"}, runEvents{refused: []refusal{stray}}, false); got.Result != ResultUnrecorded {
		t.Errorf("a refusal of another target was judged %+v", got)
	}
}

// TestJudgePassesTheLineShapesEachTierWrites: the refusals of the four checks as the code writes them at each tier, from
// the code and not from a guest's record (internal/runtime/observe's plane writes the resolved path of a file or program,
// the net line's dst is ip:port; tier landlock's supervisor writes the path as asked, and the tree's folder is already
// resolved). Compare them with the "record line shape" lines TestRootSelfTestAtTheRootTiers logs in the next guest run.
func TestJudgePassesTheLineShapesEachTierWrites(t *testing.T) {
	l := layout{work: "/tmp/tego-selftest-9/work", listenerPort: 40123}
	for _, tier := range []string{"landlock", "cgroup", "bpflsm"} {
		for _, name := range Names() {
			c, _ := checkByName(name)
			target := c.target(l)
			ev := runEvents{refused: []refusal{
				{Kind: "refused", Rule: "unmatched", Reason: "net-not-allowed", Op: "connect", Target: "127.0.0.1:53"}, // another action's
				{Kind: "refused", Rule: "rule[" + name + "]", Reason: c.reason, Op: "x", Target: target, Tier: tier},
			}}
			if got := judge(c, l, checkResult{Run: "r"}, ev, false); got.Result != ResultRefused || got.Match != MatchTarget {
				t.Errorf("tier %s, %s: judge = %+v, want refused by target", tier, name, got)
			}
		}
	}
}
