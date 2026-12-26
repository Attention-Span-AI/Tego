// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestIntegrationAHiddenFileKeepsItsName is ADR 0069's amendment of 2026-12-25 through the real binary at tier landlock:
// in a run that holds its reads for the out/.env inside its write entry, mv and ln of that file to a plain name are
// refused, each with one line naming the rule that hides it, and the file stays where it was, so the next run of the
// same contract finds it by its name; a plain file, a .env going to another refused name, and the folder that holds a
// .env move as they would without Tego.
func TestIntegrationAHiddenFileKeepsItsName(t *testing.T) {
	var allow []string
	for _, name := range []string{"sh", "mv", "ln"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{p, real} {
			if q = fmt.Sprintf("%q", q); !slices.Contains(allow, q) {
				allow = append(allow, q)
			}
		}
	}
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &askReadScene{bin: tegoBinary(t)}
	s.f = newFixtureIn(t, project, fmt.Sprintf(`version: 0
name: iheldmove
command: ["/bin/sh"]
tier: landlock
fs:
  write: ["./out/"]
exec:
  allow: [%s]
env:
  pass: ["PATH", "HOME"]
limits:
  pids: 64
record: summary
`, strings.Join(allow, ", ")), nil)
	for name, body := range map[string]string{"out/.env": "TOKEN=" + heldReadsSecret, "out/.env.old": "TOKEN=" + heldReadsSecret,
		"out/notes.txt": "plain", "out/apps/web/.env": "TOKEN=" + heldReadsSecret, "out/res/x": ""} {
		p := filepath.Join(project, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := `#!/bin/sh
t() { n=$1; shift; "$@" > out/res/$n.out 2> out/res/$n.err; echo $? > out/res/$n.rc; }
t mv mv out/.env out/moved.txt
t ln ln out/.env out/linked.txt
t plain mv out/notes.txt out/other.txt
t hidden mv out/.env.old out/.env.older
t folder mv out/apps/web out/apps/site
echo done > out/res/done
`
	if err := os.WriteFile(filepath.Join(project, "agent.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	agentOwnsTree(t, s.f.out)
	agentOwns(t, filepath.Join(project, "agent.sh"))
	s.env = isolatedEnv(t, s.f)
	run, dir := s.start(t)
	evs := s.finish(t, run, dir)
	if s.out("res/done") == "" {
		t.Fatalf("the agent did not run to its end\n%s", s.diagnose(t, dir))
	}
	for name, refused := range map[string]bool{"mv": true, "ln": true, "plain": false, "hidden": false, "folder": false} {
		rc, said := strings.TrimSpace(s.out("res/"+name+".rc")), s.out("res/"+name+".err")
		if refused && (rc == "0" || rc == "" || !strings.Contains(said, "ermission denied")) || !refused && rc != "0" {
			t.Errorf("%s: status %q, error %q; refused should be %v", name, rc, said, refused)
		}
	}
	for name, there := range map[string]bool{".env": true, "moved.txt": false, "linked.txt": false, "other.txt": true,
		".env.older": true, "apps/site/.env": true} {
		if _, err := os.Lstat(filepath.Join(s.f.out, name)); (err == nil) != there {
			t.Errorf("out/%s: %v, want it there %v", name, err, there)
		}
	}
	reasons := map[string]record.Reason{record.FSRename: record.ReasonRenameOutsideContract, record.FSLink: record.ReasonWriteOutsideContract}
	lines := map[string]int{}
	for _, e := range evs {
		var p record.FSPayload
		if e.Kind != record.KindFS || e.Verdict != record.VerdictRefused || e.DecodePayload(&p) != nil || reasons[p.Op] == "" {
			continue
		}
		lines[p.Op]++
		if p.Path != filepath.Join(s.f.out, ".env") || e.Rule != "fs.deny_read["+p.Path+"]" || e.Reason != reasons[p.Op] {
			t.Errorf("refused %s %s -> %s by %s (%s), want out/.env under its own deny_read", p.Op, p.Path, p.Path2, e.Rule, e.Reason)
		}
	}
	if lines[record.FSRename] != 1 || lines[record.FSLink] != 1 {
		t.Errorf("refused lines by op %v, want one rename and one link", lines)
	}
}
