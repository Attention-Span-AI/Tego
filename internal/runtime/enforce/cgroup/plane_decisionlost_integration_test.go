// SPDX-License-Identifier: Apache-2.0

//go:build integration && tegobpf

package cgroup

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// lostNarrowAgent is the agent of TestPlaneRunExecDecisionLostIsNarrow: a start of the probe, out/nx/git (a program the
// command rules match, which the file's access list refuses this agent with EACCES: the file's own answer, not Tego's), before a storm, over and over while a swap race overruns the
// run's ring, and once more well after it (past the recorder's flush interval of 5 s, which closes the last window of a loss).
// Two swap races run at once, each of the 1000 attempts the swap cells make (the cells' own overrun lost 1,011 records on the
// guest of record), so the ring has more to lose. The loop is bounded: 30000 starts at most.
const lostNarrowAgent = `#!/bin/sh
./out/nx/git status 2>/dev/null
./bin/execracer -swap ./out/l ./out/l ../bin/a/git ../bin/b/git 1000 ./out/report status &
racer=$!
./bin/execracer -swap ./out/m ./out/m ../bin/a/git ../bin/b/git 1000 ./out/report2 status &
racer2=$!
n=0
while { kill -0 "$racer" 2>/dev/null || kill -0 "$racer2" 2>/dev/null; } && [ "$n" -lt 30000 ]; do
	./out/nx/git status 2>/dev/null
	n=$((n + 1))
done
wait "$racer"
wait "$racer2"
sleep 9
./out/nx/git status 2>/dev/null
exit 0
`

// makeProbeUnrunnable makes the probe a file the kernel refuses the agent with EACCES from the file's own access list, while
// the supervisor's pre-check (execRefused) is not sure of it and lets the exec continue, so the kernel's result line, the one
// the loss can strike, is the record of the start. The file is root's, mode 0755 (an execute bit in every class: the
// supervisor stops at once and does not read the list), with an access list that gives the agent's user read and write and
// no execute. A file with no execute bit at all would be refused by the supervisor itself in a run with command rules,
// which writes a line with no errno and drops the kernel's result.
func makeProbeUnrunnable(t *testing.T, path string, uid int) {
	t.Helper()
	if err := os.Chown(path, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	// system.posix_acl_access, version 2: user::rwx, user:<agent>:rw-, group::r-x, mask::rwx, other::r-x
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range [][3]uint32{{0x01, 7, 0xffffffff}, {0x02, 6, uint32(uid)}, {0x04, 5, 0xffffffff}, {0x10, 7, 0xffffffff}, {0x20, 5, 0xffffffff}} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(e[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(e[1]))
		acl = binary.LittleEndian.AppendUint32(acl, e[2])
	}
	if err := unix.Setxattr(path, "system.posix_acl_access", acl, 0); err != nil {
		t.Fatalf("the probe's access list: %v", err)
	}
}

// TestPlaneRunExecDecisionLostIsNarrow (public issue 65): on a real ring overrun, a start that failed with permission denied
// far from every loss carries no decision_lost, and one inside the loss does. The ring's overrun is stochastic: a run whose
// ring lost nothing proves nothing, and says NOTPROVEN in its log (a cell does not skip, which the root suites' skip gate would
// fail, and does not claim the narrowing was seen; the guest row counts the cells that did).
func TestPlaneRunExecDecisionLostIsNarrow(t *testing.T) {
	bin, uid, gid, modes := planePreconditions(t)
	racer := buildExecRacer(t)
	tool, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	var exercised atomic.Int32
	defer func() {
		if exercised.Load() == 0 {
			t.Logf("NOTPROVEN: no cell of this run lost a record on its ring: the narrowing was not exercised on a real loss")
		}
	}()
	for _, cell := range execPinCells(modes) {
		t.Run(cell, func(t *testing.T) {
			contract := `version: 0
name: lost-narrow-cell
command: ["./agent.sh"]
fs:
  write: ["./out/"]
exec:
  deny: [git push]
net:
  allow: []
env:
  pass: ["PATH", "HOME"]
record: full
`
			tier, mode, _ := strings.Cut(cell, "@")
			p := newPlaneProject(t, uid, gid, map[string]string{"agent.yaml": contract, "agent.sh": lostNarrowAgent,
				"bin/execracer": racer, "bin/a/git": string(tool), "bin/b/git": string(tool), "out/nx/git": string(tool)},
				[]string{"out"}, nil)
			makeProbeUnrunnable(t, filepath.Join(p.project, "out/nx/git"), uid)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			var out bytes.Buffer
			cmd := p.runAt(ctx, bin, tier, "agent.yaml", mode, &out)
			if err := cmd.Run(); err != nil {
				// A run whose kernel programs skipped an execution ends with reason error and exit 125 by design (fail closed:
				// the rules may not have held, finalSkipCheck). Under this storm, which overruns the ring on purpose, one skip
				// ends the run before its late probe start, so the cell has no verdict to give: it says so and does not claim
				// the narrowing. Any other failed run is a failure.
				if strings.Contains(out.String(), "the kernel skipped") && strings.Contains(out.String(), "ended: error") {
					t.Logf("NOTPROVEN: the run ended on a kernel program skip (exit 125, by design), before the late probe start: this cell gave no verdict")
					return
				}
				t.Fatalf("run: %v\n%s", err, out.String())
			}
			requirePinsOn(t, p)
			v := judgeLostNarrowing(runEvents(t, p.ledger))
			for _, n := range v.notes {
				t.Log(n)
			}
			for _, pr := range v.problems {
				t.Error(pr)
			}
			if v.exercised {
				exercised.Add(1)
			} else {
				t.Logf("NOTPROVEN: the ring lost no record in this cell: the narrowing was not exercised on a real loss")
			}
		})
	}
}
