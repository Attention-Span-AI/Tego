// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestCompareCountsNoReadForAListingOrAPathOnlyOpen: the compare page asks the shared classifier
// (secretpath.ReadOpen, through readNothing) whether an allowed open of a secret read it. A listing of a deny_read
// folder at tier landlock (the directory marker) and an O_PATH open (the O_PATH marker) read no file's contents, so a
// run whose only allowed lines under a deny_read are those "read no secret file"; its real refusal still counts. They
// were counted as secret files read (public issue 161).
func TestCompareCountsNoReadForAListingOrAPathOnlyOpen(t *testing.T) {
	root := t.TempDir()
	t0 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	const ra, rb = "r-bbbb-0001-plainx", "r-bbbb-0002-listsx"
	const entry = "fs.deny_read[/s/secret/]"
	writeRun(t, root, ra,
		line(ra, "rr", 0, t0, "run_start", `"tier":"landlock","cwd":"/w","command":["probe"]`),
		line(ra, "rr", 1, t0.Add(time.Second), "run_end", `"reason":"exit","exit_code":0`))
	writeRun(t, root, rb,
		line(rb, "rr", 0, t0, "run_start", `"tier":"landlock","cwd":"/w","command":["probe"]`),
		line(rb, "rr", 1, t0.Add(time.Second), "fs", `"verdict":"allow","rule":"`+entry+record.DirNamesSuffix+`","op":"open","path":"/s/secret","flags":589824`),
		line(rb, "rr", 2, t0.Add(time.Second), "fs", `"verdict":"allow","rule":"`+entry+record.DirNamesSuffix+`","op":"open","path":"/s/secret/sub","flags":0`),
		line(rb, "rr", 3, t0.Add(time.Second), "fs", `"verdict":"allow","rule":"`+entry+" (O_PATH: reads nothing)"+`","op":"open","path":"/s/secret/a.txt","flags":2097152`),
		line(rb, "rr", 4, t0.Add(2*time.Second), "fs", `"verdict":"refused","rule":"`+entry+`","op":"open","path":"/s/secret/b.txt"`),
		line(rb, "rr", 5, t0.Add(2*time.Second), "refused", `"rule":"`+entry+`","reason":"read-denied","op":"open","target":"/s/secret/b.txt"`),
		line(rb, "rr", 6, t0.Add(3*time.Second), "run_end", `"reason":"exit","exit_code":0`))
	s, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	c := Compare(s.Find(ra), s.Find(rb), false)
	if c.B.SecretsOpened != 0 || c.B.SecretsRefused != 1 {
		t.Errorf("run B: %d secret files read, %d refused; want 0 and 1", c.B.SecretsOpened, c.B.SecretsRefused)
	}
	if !strings.Contains(c.Summary, "Run B (rr") || !strings.Contains(c.Summary[strings.Index(c.Summary, "Run B"):], "read no secret file") {
		t.Errorf("summary %q, want run B to read no secret file", c.Summary)
	}
}
