// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/doctor"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestRunInterruptedByEitherKeyAfterTheRunSubscribedStartsNothing (public issue 107): a Ctrl-C or a Ctrl-\ that lands
// once the run has subscribed to its signals and before the agent starts is the same interrupt: nothing is started,
// the same words, the same exit status. The context main hands the command is cancelled by SIGINT and SIGTERM only,
// so the run reads SIGQUIT through its own subscription (quitWatch). Both keys are delivered at the same point, and
// the test waits for the run's own copy of the quit key before the check reads it.
func TestRunInterruptedByEitherKeyAfterTheRunSubscribedStartsNothing(t *testing.T) {
	requireLandlockABI(t)
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(base, "tego.yaml")
	if err := os.WriteFile(cfg, []byte("ledger_root: "+filepath.Join(base, "runs")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "runs"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEGO_CONFIG", cfg)
	prevProbe, prevAnchor, prevRun, prevCapture, prevRecorder, prevHook := probeMachine, anchorPath, startRun, captureFor, recorderFor, afterRunSubscribed
	t.Cleanup(func() {
		probeMachine, anchorPath, startRun, captureFor, recorderFor, afterRunSubscribed = prevProbe, prevAnchor, prevRun, prevCapture, prevRecorder, prevHook
	})
	anchorPath = func(*config.Machine) (string, error) { return filepath.Join(base, "chain.log"), nil }
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		return &doctor.Report{Tiers: backend.Probe{backend.TierLandlock: true}}, nil
	}
	captureFor = func(*agent.RuleTable, *config.Machine, enforce.Backend) ([]source.Source, []source.Gap) {
		return nil, nil
	}
	recorderFor = func(*agent.RuleTable, *slog.Logger) func(string) (source.Source, error) { return nil }
	started := 0
	startRun = func(context.Context, *agent.RuleTable, []string, tegoruntime.Deps) (tegoruntime.Result, error) {
		started++
		return tegoruntime.Result{}, nil
	}

	var words []string
	for _, key := range []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT} {
		started = 0
		ctx, cancel := context.WithCancel(context.Background())
		afterRunSubscribed = func(q *quitWatch) {
			if key == syscall.SIGINT {
				cancel() // what main's context does on a SIGINT
				return
			}
			if err := syscall.Kill(os.Getpid(), syscall.SIGQUIT); err != nil {
				t.Error(err)
				return
			}
			<-q.ch // the run's own copy has arrived
			q.ch <- syscall.SIGQUIT
		}
		var stderr bytes.Buffer
		code := runRun(ctx, runOptions{contract: filepath.Join("testdata", "minimal.yaml"),
			command: []string{"true"}, offline: true}, &stderr)
		cancel()
		out := stderr.String()
		if started != 0 || code != identity.ExitLauncher || !strings.Contains(out, "interrupted before the agent started; nothing was run") {
			t.Errorf("%v: started %d times, exit %d, stderr:\n%s\nwant no start, 125, interrupted", key, started, code, out)
		}
		words = append(words, out)
	}
	if len(words) == 2 && words[0] != words[1] {
		t.Errorf("the two keys read differently:\nINT:  %q\nQUIT: %q", words[0], words[1])
	}
}

// TestStopKeyNoticeIsForATerminalOnly (public issue 107): the one line a person's key gets says the run is stopping,
// how long the agent has and that a second press ends it at once; it is written to a terminal and never into a pipe
// or a log.
func TestStopKeyNoticeIsForATerminalOnly(t *testing.T) {
	prev := stderrIsTerminal
	t.Cleanup(func() { stderrIsTerminal = prev })

	stderrIsTerminal = func() bool { return true }
	var term bytes.Buffer
	notice := stopKeyNotice(runOptions{}, &term)
	if notice == nil {
		t.Fatal("no notice for a terminal")
	}
	notice(syscall.SIGQUIT, 10*time.Second)
	want := "\ntego run: stopping: the agent has 10s to finish; press Ctrl-C or Ctrl-\\ again to end it at once\n"
	if term.String() != want {
		t.Fatalf("the line is %q, want %q", term.String(), want)
	}
	term.Reset()
	stopKeyNotice(runOptions{cmd: "tego watch", watched: true}, &term)(syscall.SIGINT, 90*time.Second)
	if !strings.HasPrefix(term.String(), "\ntego watch: stopping: the agent has 1m30s to finish;") {
		t.Fatalf("a watch's line: %q", term.String())
	}

	stderrIsTerminal = func() bool { return false }
	var pipe bytes.Buffer
	if n := stopKeyNotice(runOptions{}, &pipe); n != nil || pipe.Len() != 0 {
		t.Fatalf("a pipe got a notice: %v %q", n != nil, pipe.String())
	}
}
