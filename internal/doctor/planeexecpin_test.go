// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/execpin"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// TestPlanePinImagesRun is the exec pin cell's machinery without a plane (ADR 0048 (7)): the gate says ready, waits
// for its go-ahead and execs its descriptor 4 with its argv[1:]; the probe writes its byte to descriptor 3 and ends
// once its stdin does; a #! script whose interpreter is /proc/self/fd/5 runs the probe; an exec the kernel refuses
// ends the gate with the errno as its status; and a gate doctor traces with PTRACE_SEIZE execs as an untraced one
// does when nothing refuses it. Outside every run each of these execs passes, so the cell's outcomes in a plane's
// run are the plane's.
func TestPlanePinImagesRun(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skipf("the cell's images are x86-64 code; this is %s", runtime.GOARCH)
	}
	var fds []*sys.FD
	t.Cleanup(func() {
		for _, fd := range fds {
			_ = fd.Close()
		}
	})
	memfd := func(name string, b []byte) *sys.FD {
		fd, err := planePinMemfd(name, b)
		if err != nil {
			t.Fatal(err)
		}
		fds = append(fds, fd)
		return fd
	}
	gate := memfd(planePinGateName, planePinGateImage())
	probe := memfd(planePinProbeName, planePinProbeImage())
	script := memfd(planePinScriptName, []byte("#!"+planePinInterp+"\n"))
	junk := memfd("tego-pin-junk", []byte("not an image\n"))
	c := &planePinCell{}
	for _, tc := range []struct {
		name   string
		target *sys.FD
		try    planePinTry
		want   string
	}{
		{"probe", probe, planePinTry{argv: []string{planePinProbeName, "a"}}, planePinRan},
		{"long vector", probe, planePinTry{argv: planePinLongVector()}, planePinRan},
		{"script", script, planePinTry{argv: []string{planePinScriptName}}, planePinRan},
		{"traced", probe, planePinTry{argv: []string{"git-status"}, tracer: planePinTracedOutside}, planePinRan},
		{"not an image", junk, planePinTry{argv: []string{"junk"}}, "status 0x800, "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := startPinGate(nil, gate, tc.target, probe, tc.try.argv)
			if err != nil {
				t.Fatal(err)
			}
			defer g.stop()
			got, err := c.try(tc.try, g)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got, tc.want) || tc.want == planePinRan && got != planePinRan {
				t.Errorf("outcome %q, want %q", got, tc.want)
			}
		})
	}
}

// TestPlaneChildrenGetNoEnvironment: a run's launcher probes with a saved sign-in in its own environment by then, and
// neither the probe's children nor the exec pin cell's gates may carry a copy of it.
func TestPlaneChildrenGetNoEnvironment(t *testing.T) {
	t.Setenv("CODEX_API_KEY", "saved-token")
	child, err := startPlaneChildAs(nil, "ptrace-target", "", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer child.stop()
	pids := map[string]int{"a child of the probe": child.cmd.Process.Pid}
	if runtime.GOARCH == "amd64" { // the cell's images are x86-64 code, and no other machine starts a gate
		var fds []*sys.FD
		for _, img := range [][]byte{planePinGateImage(), planePinProbeImage()} {
			fd, err := planePinMemfd("tego-pin-env", img)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = fd.Close() })
			fds = append(fds, fd)
		}
		gate, err := startPinGate(nil, fds[0], fds[1], fds[1], []string{planePinProbeName, "a"})
		if err != nil {
			t.Fatal(err)
		}
		defer gate.stop()
		pids["a gate of the exec pin cell"] = gate.cmd.Process.Pid
	}
	for what, pid := range pids {
		if env, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ"); err != nil || len(env) != 0 {
			t.Errorf("%s has %d variables in its environment (%v), want none", what, bytes.Count(env, []byte{0}), err)
		}
	}
}

// TestPlanePinTracedTries: the plane refuses a guarded exec whose tracer is a process of a run and no other
// (bpf/decide_execpin.h), so the cell asks for both answers: the tries that want the refusal are traced by the writer,
// which is in the cell's run, and doctor's own trace, from outside every run, wants the exec to run. The pin of each is
// guarded, since the rule reads only guarded ones.
func TestPlanePinTracedTries(t *testing.T) {
	got := map[string]string{}
	for _, try := range planePinTries(execpin.Ident{Dev: 1, Ino: 2}, execpin.Ident{Dev: 1, Ino: 3}) {
		if try.tracer == planePinUntraced {
			if try.answer == 6 {
				t.Errorf("answer 6 (%s) is not traced", try.name)
			}
			continue
		}
		if try.answer != 6 || try.pin == nil || !try.pin.Guard {
			t.Errorf("answer %d (%s) is traced: want an answer 6 with a guarded pin", try.answer, try.name)
		}
		got[try.name] = map[planePinTracer]string{planePinTracedInRun: "in the run", planePinTracedOutside: "outside"}[try.tracer] +
			": " + try.want
	}
	want := map[string]string{
		"traced k = 1 dashed form":    "in the run: " + planeRefused,
		"traced long vector":          "in the run: " + planeRefused,
		"traced from outside the run": "outside: " + planePinRan,
	}
	if !maps.Equal(got, want) {
		t.Errorf("traced tries %v, want %v", got, want)
	}
}

// TestPlanePinPeerTraces: the cell's writer traces another process until it ends, and that process's parent is told of
// its end only once the writer has waited for it. So a try whose gate the writer traces ends as an untraced one does,
// with the gate's own status.
func TestPlanePinPeerTraces(t *testing.T) {
	planeChildEnv = []string{anyTracerEnv + "=1"}
	t.Cleanup(func() { planeChildEnv = []string{} })
	target, err := startPlaneChildAs(nil, "ptrace-target", "", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer target.stop()
	writer, err := startPlaneChildAs(nil, planePinWriterRole, "-", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.stop()
	pid := target.cmd.Process.Pid
	c := &planePinCell{writer: writer}
	if err := c.askPeer("trace", pid); err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatal(err)
	}
	if want := "\nTracerPid:\t" + strconv.Itoa(writer.cmd.Process.Pid) + "\n"; !strings.Contains(string(status), want) {
		t.Errorf("the target's status lacks %q:\n%s", want, status)
	}
	_ = target.stdin.Close()
	if err := c.askPeer("reap", pid); err != nil {
		t.Fatal(err)
	}
	if err := target.wait(); err != nil {
		t.Errorf("the traced process's own end: %v", err)
	}
	// A process the writer does not trace is an error, never an outcome of a try.
	if err := c.askPeer("reap", pid); err == nil {
		t.Error("the writer waited for a process it does not trace")
	}
	for _, line := range []string{"trace", "trace x", "trace 0", "reap -1", "trace 1 2", "write 1", "write 1 x"} {
		if got := planePinPeerDo(line); !strings.HasPrefix(got, "failed: not write") {
			t.Errorf("%q: %q, want the usage", line, got)
		}
	}
}

// TestPlanePinGateWaitWithoutAReapIsAnError: a Wait that fails before it reaps the gate leaves no ProcessState,
// and wait returns that error, where it read the status from a nil ProcessState and panicked.
func TestPlanePinGateWaitWithoutAReapIsAnError(t *testing.T) {
	g := &planePinGate{cmd: proc.Command("true"), done: make(chan struct{}), waitErr: errors.New("exec: Wait was already called")}
	close(g.done)
	if _, err := g.wait(); err == nil || !strings.Contains(err.Error(), "Wait was already called") {
		t.Fatalf("wait = %v, want the error of the Wait that did not reap the gate", err)
	}
	if !g.ended {
		t.Fatal("wait did not mark the gate ended")
	}
}
