// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// terminalRunOutput captures the command's actual stderr while selecting its terminal presentation.
// The runtime remains the test's stand-in; no agent process is launched.
func terminalRunOutput(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return terminalRunOutputVia(t, false, args...)
}

// terminalRunOutputVia is terminalRunOutput, with the command handed its parent's checked output instead of the
// process's own standard error when nested is set: how a run re-entered inside a user scope is started.
func terminalRunOutputVia(t *testing.T, nested bool, args ...string) (int, string, string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	oldErr, oldTTY := os.Stderr, stderrIsTerminal
	os.Stderr, stderrIsTerminal = f, func() bool { return true }
	defer func() { os.Stderr, stderrIsTerminal = oldErr, oldTTY }()
	var out strings.Builder
	var errs io.Writer = os.Stderr
	if nested {
		errs = &outputWriter{dst: os.Stderr}
	}
	code := mainWith(t.Context(), append([]string{"tego", "run"}, args...), &out, errs, []Command{cmdRun()})
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), string(b)
}

func TestTerminalRunEndDisclosures(t *testing.T) {
	for _, tc := range []string{"verified", "unverified", "unchecked", "receipt-error", "record-off", "nonzero", "signal", "lost-end", "reads-unknown"} {
		t.Run(tc, func(t *testing.T) {
			root, anchor := summaryHarness(t)
			id := summaryLedger(t, root, anchor)
			res := tegoruntime.Result{RunID: id, Reason: record.RunEndExit}
			switch tc {
			case "unverified":
				p := filepath.Join(root, id, "events.jsonl")
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				b = []byte(strings.Replace(string(b), "/w/proj/out.txt", "/w/proj/bad.txt", 1))
				if err := os.WriteFile(p, b, 0600); err != nil {
					t.Fatal(err)
				}
			case "receipt-error":
				if err := os.Remove(filepath.Join(root, id, "events.jsonl")); err != nil {
					t.Fatal(err)
				}
			case "signal":
				res.Reason = record.RunEndSignal
			}
			var expected *endSummary
			startRun = func(_ context.Context, rt *agent.RuleTable, _ []string, d tegoruntime.Deps) (tegoruntime.Result, error) {
				expected = summarizeRun(t.Context(), d.Config, d.AnchorPath, res, rt.Record)
				// These receipt states exercise presentation independently of the record builder.
				switch tc {
				case "unchecked":
					expected.chain = "chain not checked (no chain anchor)"
				case "nonzero":
					n := 3
					expected.rc.ExitCode = &n
				case "signal":
					expected.rc.ExitCode = nil
					expected.rc.EndReason = record.RunEndSignal
					expected.rc.Signal = 15
				case "lost-end":
					expected.rc.Ended = false
				case "reads-unknown":
					expected.rc.ReadsNotified = nil
				}
				return res, nil
			}
			// For receipt-only states use ended directly; other cases exercise the command's selection too.
			if tc == "unchecked" || tc == "nonzero" || tc == "signal" || tc == "lost-end" || tc == "reads-unknown" {
				// Reuse the stub's construction with its configured machine.
				m, _, err := loadMachine(config.TrustWarn)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = startRun(t.Context(), &agent.RuleTable{Record: agent.RecordSummary}, nil, tegoruntime.Deps{Config: m, AnchorPath: anchor})
				var b strings.Builder
				(&runTerminal{}).ended(&b, "minimal", expected)
				if got := b.String(); strings.Contains(got, "✓") || !strings.Contains(got, expected.text()+expected.readsLine()) {
					t.Fatalf("lost disclosure:\n%s\nwant:\n%s", got, expected.text()+expected.readsLine())
				}
				return
			}
			args := []string{"testdata/minimal.yaml", "--offline"}
			if tc == "record-off" {
				args = append(args, "--record", "off")
			}
			code, _, got := terminalRunOutput(t, args...)
			if code != identity.ExitOK {
				t.Fatalf("exit %d:\n%s", code, got)
			}
			if tc == "verified" {
				want := "\n  ✓ Run finished: minimal exited normally (code 0), under Basic protection.\n      Refused 2 actions · asked you 1 time · wrote 1 file · record verified\n" +
					"      Details: tego receipt " + sessionName("minimal", id) + "\n"
				if !strings.HasSuffix(got, want) {
					t.Fatalf("verified footer changed:\n%s", got)
				}
			} else if strings.Contains(got, "✓ Run finished") || !strings.Contains(got, expected.text()+expected.readsLine()) {
				t.Fatalf("lost disclosure:\n%s\nwant:\n%s", got, expected.text()+expected.readsLine())
			}
		})
	}
}

func TestTerminalRunKeepsHeldLabelDisclosures(t *testing.T) {
	summaryHarness(t)
	notes := []string{
		"fs.apparmor_assume_root_namespace: true accepts hidden-ancestor risk when namespace depth is unreadable; run_start.best_effort records apparmor/assumed-root-namespace",
		"AppArmor namespace depth is unreadable (permission denied): file completions return EACCES / Permission denied (held-label-unavailable); expose readable securityfs from the root AppArmor policy namespace, or have the container administrator accept hidden-ancestor risk with fs.apparmor_assume_root_namespace: true",
		"the host's security modules could not be read (permission denied); a file open that tego checks and makes for the agent is refused when its security labels cannot be verified; permit lsm_list_modules in the outer seccomp filter or expose readable /sys/kernel/security/lsm",
	}
	startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, d tegoruntime.Deps) (tegoruntime.Result, error) {
		for _, s := range notes {
			d.Warn(tegoruntime.WarnHeldLabel, s)
		}
		d.Warn(tegoruntime.WarnDenyReadFrozen, "frozen-directory informational note")
		return tegoruntime.Result{}, nil
	}
	code, _, got := terminalRunOutput(t, "testdata/minimal.yaml", "--offline")
	if code != identity.ExitOK {
		t.Fatalf("exit %d: %s", code, got)
	}
	for _, s := range notes {
		if want := "note: tego run: " + s + " [held-label]\n"; !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "frozen-directory informational note") {
		t.Errorf("ordinary frozen-directory note became noisy:\n%s", got)
	}
}

func TestTerminalRunAlwaysNamesRulesFile(t *testing.T) {
	for _, v := range []string{"TEGO_HOST_KIND", "WSL_DISTRO_NAME", "TEGO_ON_MAC"} {
		t.Setenv(v, "") // a Windows PC's run line names no link (TestTheLiveLinkIsNeverADeadOne)
	}
	old := stderrIsTerminal
	stderrIsTerminal = func() bool { return true }
	t.Cleanup(func() { stderrIsTerminal = old })
	m := config.Builtin()
	m.Home = t.TempDir()
	path := filepath.Join(m.Home, "edited.yaml")
	for _, body := range []string{
		"version: 0\nname: handmade\n# Chosen in tego start: Base development rules\n",
		"# Chosen in tego start: Base development rules\nversion: 0\nname: edited\nfs:\n  write: [/other/]\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		q := quietRun(runOptions{}, m, &record.ContractSource{Path: path}, &outputWriter{dst: os.Stderr})
		if q == nil {
			t.Fatal("terminal mode not selected")
		}
		var b strings.Builder
		err := sessionStarted(&agent.RuleTable{Contract: &agent.Contract{Name: "helper"}}, &b, q, nil)(tegoruntime.StartedRun{ID: identity.RunID("r-519c2703-0dmw7w54wuixg-naw97n")})
		// The rules file is named; the name tego setup wrote in its comment says nothing to a reader and is left out.
		want := "\n  ✓ Started run helper-w97n · rules ~/edited.yaml\n      Watch it live: tego dashboard\n\n"
		if err != nil || b.String() != want {
			t.Fatalf("start: %v\ngot %q\nwant %q", err, b.String(), want)
		}
	}
}

// The link is given only where the dashboard answers; with none running the line has the command that starts it. On a
// Windows PC the loopback address printed inside Tego's Linux does not reach the dashboard from a Windows browser, so the
// line says how to open it. In a WSL distribution of the person's own there is no Windows command to open it with: the
// link stays, with where it works.
func TestTheLiveLinkIsNeverADeadOne(t *testing.T) {
	old := stderrIsTerminal
	stderrIsTerminal = func() bool { return true }
	t.Cleanup(func() { stderrIsTerminal = old })
	dash := dashboardStandIn(t)
	for _, c := range []struct {
		env, distro string
		running     bool
		want        string
	}{
		{"windows", "tego", true, "      Watch it live: open it with: tego dashboard (from Windows)\n"},
		{"", "", true, "      Watch it live: " + dash.URL + "/runs/r-519c2703-0dmw7w54wuixg-naw97n\n"},
		{"", "Ubuntu-24.04", true, "      Watch it live: " + dash.URL + "/runs/r-519c2703-0dmw7w54wuixg-naw97n (in a browser inside this Linux)\n"},
		{"", "", false, "      Watch it live: tego dashboard\n"},
		{"", "Ubuntu-24.04", false, "      Watch it live: tego dashboard\n"},
		{"mac", "", false, "      Watch it live: tego dashboard, typed on your Mac\n"},
	} {
		t.Setenv("TEGO_HOST_KIND", c.env)
		t.Setenv("WSL_DISTRO_NAME", c.distro)
		t.Setenv("TEGO_ON_MAC", "")
		m := config.Builtin()
		m.Home = dashboardHome(t)
		link := dash.URL + "/?t=0123abcd"
		if !c.running {
			link = "http://127.0.0.1:1/?t=0123abcd" // the log of one that is gone
		}
		write(t, dashboardLog(m.Home), "Tego dashboard: "+link+"\n")
		q := quietRun(runOptions{}, m, nil, &outputWriter{dst: os.Stderr})
		if q == nil {
			t.Fatal("terminal mode not selected")
		}
		var b strings.Builder
		if err := sessionStarted(&agent.RuleTable{Contract: &agent.Contract{Name: "helper"}}, &b, q, nil)(tegoruntime.StartedRun{ID: identity.RunID("r-519c2703-0dmw7w54wuixg-naw97n")}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), c.want) || strings.Contains(b.String(), "t=0123abcd") {
			t.Errorf("host %q, running %v: %q, want %q", c.env, c.running, b.String(), c.want)
		}
	}
}

// TestRunLegacyOutput pins both streams to 421d678's run.go and runsummary.go output.
// The fixtures were captured with those files overlaid from git show, with only the minted id normalized.
func TestRunLegacyOutput(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		name := "pipe"
		if verbose {
			name = "verbose"
		}
		t.Run(name, func(t *testing.T) {
			root, _ := summaryHarness(t)
			t.Setenv("TEGO_HINTS", "on")
			var id string
			startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, d tegoruntime.Deps) (tegoruntime.Result, error) {
				id = summaryLedger(t, root, d.AnchorPath)
				if d.Started != nil {
					if err := d.Started(tegoruntime.StartedRun{ID: identity.RunID(id)}); err != nil {
						return tegoruntime.Result{}, err
					}
				}
				d.Warn(tegoruntime.WarnHeldLabel, "label note")
				d.Warn(tegoruntime.WarnDenyReadFrozen, "frozen-directory note")
				_, _ = io.WriteString(d.Stdio.Out, "agent stdout\n")
				_, _ = io.WriteString(d.Stdio.Err, "agent stderr\n")
				return tegoruntime.Result{RunID: id, Reason: record.RunEndExit}, nil
			}
			outR, outW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			errR, errW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer outR.Close()
			defer errR.Close()
			oldOut, oldErr, oldTTY := os.Stdout, os.Stderr, stderrIsTerminal
			os.Stdout, os.Stderr = outW, errW
			stderrIsTerminal = func() bool { return verbose }
			defer func() { os.Stdout, os.Stderr, stderrIsTerminal = oldOut, oldErr, oldTTY }()
			// The rules pin what the check before the run would otherwise say about this build or this
			// environment; the streams pinned here are the run's own.
			// The built-in deny_read scan for .env files walks the contract's folder and the working directory under a time
			// limit of its own (2 s), and says so on stderr when it runs out: this package's folder holds hundreds of
			// files, so on a host whose disk is busy the walk ran out and the golden stderr differed. The run is made from a
			// folder that holds the contract and nothing else, so the walk is of one file and its time is nobody's guess.
			golden, err := filepath.Abs("testdata")
			if err != nil {
				t.Fatal(err)
			}
			contract, err := os.ReadFile(filepath.Join(golden, "run-legacy.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			workDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(workDir, "run-legacy.yaml"), contract, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Chdir(workDir)
			// The note that explains a start slower than a second ("preparing enforcement ...") is the product's own and
			// is not in these goldens; a host whose disk is busy took longer than that to reach the stubbed start, and
			// the note landed in stderr. The test pins a run's output, not how long the host takes to start one.
			oldWait := startupWaitAfter
			startupWaitAfter = time.Hour
			defer func() { startupWaitAfter = oldWait }()
			args := []string{"tego", "run", "run-legacy.yaml", "--offline"}
			if verbose {
				args = append(args, "-v")
			}
			code := mainWith(t.Context(), args, os.Stdout, os.Stderr, []Command{cmdRun()})
			_ = outW.Close()
			_ = errW.Close()
			out, err := io.ReadAll(outR)
			if err != nil {
				t.Fatal(err)
			}
			errs, err := io.ReadAll(errR)
			if err != nil {
				t.Fatal(err)
			}
			if code != identity.ExitOK {
				t.Fatalf("exit %d: %s", code, errs)
			}
			errs = []byte(strings.ReplaceAll(strings.ReplaceAll(string(errs), id, "<run>"), shortRun(root, id), "<short-run>"))
			streams := map[string]string{"stdout": string(out), "stderr": strings.ReplaceAll(string(errs), id, "<run>")}
			for stream, got := range streams {
				path := filepath.Join(golden, "run-421d678-"+name+"-"+stream+".golden")
				if *updateGolden {
					if err := os.WriteFile(path, []byte(got), 0644); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if got != string(want) {
					t.Errorf("%s differs from 421d678:\ngot %q\nwant %q", stream, got, want)
				}
			}
		})
	}
}

func TestQuietRunUsesStderrTerminalRule(t *testing.T) {
	old := stderrIsTerminal
	defer func() { stderrIsTerminal = old }()
	stderrIsTerminal = func() bool { return true }
	m := config.Builtin()
	t.Setenv("CI", "true")
	// stdout is a pipe in this test invocation. By the PR's explicit rule only stderr selects quietRun.
	if quietRun(runOptions{}, m, nil, &outputWriter{dst: os.Stderr}) == nil {
		t.Fatal("stderr terminal must select terminal mode even in CI with stdout piped")
	}
	for _, o := range []runOptions{{verbose: true}, {cmd: "tego watch"}} {
		if quietRun(o, m, nil, &outputWriter{dst: os.Stderr}) != nil {
			t.Fatal("verbose or --cmd selected terminal mode")
		}
	}
	stderrIsTerminal = func() bool { return false }
	if quietRun(runOptions{}, m, nil, &outputWriter{dst: os.Stderr}) != nil {
		t.Fatal("piped stderr selected terminal mode")
	}
}

// Every qualification of the summary must also prevent an unqualified success footer.
func TestTerminalFooterSummaryDisclosures(t *testing.T) {
	zero := 0
	cases := []struct {
		name   string
		change func(*endSummary)
		want   string
	}{
		{"receipt-error", func(s *endSummary) { s.rc = nil; s.err = errors.New("unreadable") }, "summary not available (unreadable)"},
		{"chain-unchecked", func(s *endSummary) { s.chain = "chain not checked (no anchor)" }, "chain not checked (no anchor)"},
		{"chain-invalid", func(s *endSummary) { s.chain = "chain does not verify (changed)" }, "chain does not verify (changed)"},
		{"record-off", func(s *endSummary) { s.recordOff = true }, recordOffClause},
		{"runtime-outcome", func(s *endSummary) { s.how = "signalled" }, "tego run:"},
		{"no-end", func(s *endSummary) { s.rc.Ended = false }, "still running"},
		{"nonzero", func(s *endSummary) { n := 3; s.rc.ExitCode = &n }, "exited with code 3"},
		{"signal", func(s *endSummary) { s.rc.ExitCode = nil; s.rc.EndReason = record.RunEndSignal; s.rc.Signal = 15 }, "ended by signal 15"},
		{"reads-unknown", func(s *endSummary) { s.rc.ReadsNotified = nil }, readsLineUnknown},
		{"reads-off", func(s *endSummary) { s.rc.ReadsNotified = &record.ReadsNotified{Why: record.ReadsNotifiedWhyReasonOff} }, readsLineReasonOff},
		{"reads-unsupervised", func(s *endSummary) {
			s.rc.ReadsNotified = &record.ReadsNotified{Why: record.ReadsNotifiedWhyNoSupervisor}
		}, readsLineNoSupervisor},
	}
	// Include an unfamiliar code: new record/refusal gap reasons must not need a second footer guard.
	for _, gap := range []receipt.CoverageGap{
		{Field: "record", Code: receipt.CodeMissedActions, Why: "some actions were missed"},
		{Field: "record", Code: receipt.CodeRecordUncertain, Why: "recording is uncertain"},
		{Field: "refusals", Code: receipt.CodeRulesUncertain, Why: "the rules may not have held"},
		{Field: "record", Code: "future-code", Why: "a future qualification\x1b[2J"},
	} {
		cases = append(cases, struct {
			name   string
			change func(*endSummary)
			want   string
		}{
			gap.Code, func(s *endSummary) { s.rc.Coverage = receipt.Coverage{Gaps: []receipt.CoverageGap{gap}} }, record.Printable(gap.Why),
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &endSummary{run: "r-519c2703-0dmw7w54wuixg-naw97n", chain: "chain verified", rc: &receipt.Receipt{
				Ended: true, EndReason: record.RunEndExit, ExitCode: &zero,
				ReadsNotified: &record.ReadsNotified{Notified: true}, Coverage: receipt.Coverage{Complete: true},
			}}
			tc.change(s)
			var out strings.Builder
			if (&runTerminal{}).ended(&out, "helper", s) || strings.Contains(out.String(), "✓") {
				t.Fatalf("qualified run got success footer: %s", out.String())
			}
			if want := s.text() + s.readsLine(); out.String() != want || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("lost disclosure %q:\n%s\nfull summary:\n%s", tc.want, out.String(), want)
			}
		})
	}
}

// calmSummary is the summary of an ordinary successful run at Basic protection, as the receipt reads it.
func calmSummary() *endSummary {
	code := 0
	rc := &receipt.Receipt{}
	rc.Tier, rc.Ended, rc.EndReason, rc.ExitCode = "landlock", true, record.RunEndExit, &code
	rc.Refusals.Total = 1
	rc.Files = receiptspec.Files{Recorded: true, Written: []string{"demo-out/tego-hello.txt"}}
	rc.ReadsNotified = &record.ReadsNotified{Why: record.ReadsNotifiedWhyReasonOff}
	return &endSummary{run: "r-c6ec8e04-0dn90w0zx2mro-hrwx5f", rc: rc, chain: "chain verified"}
}

// TestEndedIsCalmAtBasicProtectionAndNamesWhatItDoesNotCount: every Basic run with the built-in deny_read list records
// the tier's declared gap, and that gap used to keep the closing lines from ever taking the calm form. It no longer does:
// the three lines say what happened, and the third names the limit and where the full account is. The limit's own
// sentence stays in the receipt (its Coverage) and in the summary of a pipe, -v or a run that needs the long form.
func TestEndedIsCalmAtBasicProtectionAndNamesWhatItDoesNotCount(t *testing.T) {
	sum := calmSummary()
	sum.rc.Coverage.Gaps = []receiptspec.CoverageGap{{Field: "record", Code: receiptspec.CodeMissedActions, Class: receiptspec.ClassDeclaredTierLimit, Why: "unprivileged-tier"}}
	var b strings.Builder
	if !(&runTerminal{}).ended(&b, "tego-demo", sum) {
		t.Fatalf("a run that ended well was not given the calm ending:\n%s", b.String())
	}
	want := "\n  ✓ Run finished: tego-demo exited normally (code 0), under Basic protection.\n" +
		"      Refused 1 action · asked you 0 times · wrote 1 file · record verified\n" +
		"      Details, and what Basic does not count: tego receipt tego-demo-wx5f\n"
	if b.String() != want {
		t.Errorf("calm ending\n got %q\nwant %q", b.String(), want)
	}
	// What the calm lines leave out is still said where the details are: the long summary.
	if long := sum.text(); !strings.Contains(long, "ended (exited with code 0)") {
		t.Errorf("the long summary lost its first line:\n%s", long)
	}
}

// TestEndedKeepsTheLongSummaryWhenSomethingNeedsSaying: a gap that is not the tier's own blind spot, a refusal told apart
// by its program, a nonzero exit or an incomplete record each keep the full closing lines and return false, so the caller
// adds its next step. Nothing true is dropped to make a run look calm.
func TestEndedKeepsTheLongSummaryWhenSomethingNeedsSaying(t *testing.T) {
	for name, edit := range map[string]func(*endSummary){
		"another record gap": func(s *endSummary) {
			s.rc.Coverage.Gaps = []receiptspec.CoverageGap{{Field: "record", Code: receiptspec.CodeMissedActions, Why: "capture-lost"}}
		},
		"a refusals gap": func(s *endSummary) {
			s.rc.Coverage.Gaps = []receiptspec.CoverageGap{{Field: "refusals", Code: receiptspec.CodeMissedActions, Why: "x"}}
		},
		"chain not checked": func(s *endSummary) { s.chain = "chain not checked (no chain anchor)" },
		"nonzero exit":      func(s *endSummary) { n := 3; s.rc.ExitCode = &n },
		"reads unknown":     func(s *endSummary) { s.rc.ReadsNotified = nil },
		"record off":        func(s *endSummary) { s.recordOff = true },
	} {
		t.Run(name, func(t *testing.T) {
			sum := calmSummary()
			edit(sum)
			var b strings.Builder
			if (&runTerminal{}).ended(&b, "tego-demo", sum) || strings.Contains(b.String(), "✓") || !strings.HasPrefix(b.String(), "tego run: r-c6ec8e04") {
				t.Errorf("got the calm ending where the long summary is owed:\n%s", b.String())
			}
		})
	}
}

// TestQuietRunSeesThroughTheWrapperOfAReenteredCommand: a run started outside the user manager's cgroup (every ssh
// session's shell) is re-entered inside a user scope, and its command is handed its parent's checked output. The
// terminal form of its start and end lines, and every other answer about the process's own standard error, must hold
// there as they do for a run that needs no scope.
func TestQuietRunSeesThroughTheWrapperOfAReenteredCommand(t *testing.T) {
	old := stderrIsTerminal
	stderrIsTerminal = func() bool { return true }
	t.Cleanup(func() { stderrIsTerminal = old })
	m := config.Builtin()
	m.Home = t.TempDir()
	outer := &outputWriter{dst: os.Stderr}
	if quietRun(runOptions{}, m, nil, outputOf(outer)) == nil {
		t.Error("the terminal form was lost for a re-entered command")
	}
	if got := outputOf(outer); got != outer {
		t.Error("outputOf wrapped a checked output a second time")
	}
	var b strings.Builder
	if quietRun(runOptions{}, m, nil, outputOf(&b)) != nil {
		t.Error("a buffer was taken for the process's terminal")
	}
}

// TestAReenteredTerminalRunSaysNoFrozenFolderNote: the eleven-folder note that said which folders a deny_read lists once at
// launch was printed before every run started from an ssh session's shell, because the re-entered command's output hid the
// terminal. In a terminal the note is gone (the receipt's Coverage and tego machine check --verbose keep its fact); with -v, or to
// a pipe, it is printed as it always was.
func TestAReenteredTerminalRunSaysNoFrozenFolderNote(t *testing.T) {
	summaryHarness(t)
	startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, d tegoruntime.Deps) (tegoruntime.Result, error) {
		d.Warn(tegoruntime.WarnDenyReadFrozen, "deny_read lists /, /home once, at launch")
		return tegoruntime.Result{}, nil
	}
	for _, nested := range []bool{false, true} {
		code, _, got := terminalRunOutputVia(t, nested, "testdata/minimal.yaml", "--offline")
		if code != identity.ExitOK || strings.Contains(got, "deny_read lists") {
			t.Errorf("nested %v: exit %d:\n%s", nested, code, got)
		}
	}
	_, _, got := terminalRunOutputVia(t, true, "testdata/minimal.yaml", "--offline", "-v")
	if !strings.Contains(got, "note: tego run: deny_read lists /, /home once, at launch [deny-read-frozen]") {
		t.Errorf("-v lost the note:\n%s", got)
	}
}
