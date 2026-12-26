// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// A compiled fact may add a warning, a refusal or a block and never takes one away (C1). Over the contracts the demos
// ship and random edits of them, with the facts read: the direction and the acknowledgement are the compiled
// comparison's whatever a sentence says, every live block the file's own reading offers is offered still, and a
// sentence says "No change" only where a known fact says the entry does the same before and after, or the family does.
func TestFactsOnlyAddToWhatThePreviewOffersOverTheShippedContracts(t *testing.T) {
	t.Parallel()
	shipped, err := filepath.Glob("../../../examples/*/contracts/*.yaml")
	if err != nil || len(shipped) < 6 {
		t.Fatalf("the shipped contracts: %v %v", shipped, err)
	}
	pool := map[string][]string{
		"exec.allow":    {"curl", "python3", "/usr/bin/git", "git push", "rm", "cat", "/usr/bin/cat", "ls", "/usr/bin/ls", "sh"},
		"net.allow":     {"api.example.com:443", "192.0.2.7:443", "*.cdn.example.net", "192.0.2.0/28:443"},
		"net.ask":       {"pypi.org:443", "192.0.2.8:443"},
		"fs.write":      {"./out/", "./tmp/", "./out/sub/", "~/.ssh/"},
		"fs.ask":        {"./docs/", "./out/"},
		"fs.ask_read":   {"./docs/", "./secret/"},
		"fs.deny_read":  {"./docs/", "./secret/", "./vault/", "./*.pem"},
		"fs.deny_write": {"./out/", "./out/sub/", "./tmp/"},
	}
	keys := []string{"exec.allow", "net.allow", "net.ask", "fs.write", "fs.ask", "fs.ask_read", "fs.deny_read", "fs.deny_write"}
	rng := rand.New(rand.NewSource(1612))
	read, planned := 0, 0
	// One contract of ours beside the shipped ones: programs spelled by path and by bare name, which the compiled
	// comparison counts differently from the one place a fact reads.
	byName := filepath.Join(t.TempDir(), "byname.yaml")
	if err := os.WriteFile(byName, []byte("version: 0\nname: byname\ncommand: [sh]\ntier: landlock\nexec:\n  allow: [sh, /usr/bin/cat, ls]\nfs:\n  write: [./out/]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range append(shipped, byName) {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f := realFixture(t)
		f.factsWorld(t)
		f.live[runA2] = true
		f.held = true
		// The demo scripts fill the @@words@@ in: a folder of the project for each, an address and a port where one is meant.
		ph := filepath.Join(f.proj, "ph")
		for _, d := range []string{ph, filepath.Join(f.dir, "secrets")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		text = []byte(strings.ReplaceAll(string(text), `"@@PORT@@"`, "9"))
		bin := filepath.Join(f.dir, "bin")
		if err := os.MkdirAll(bin, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range []string{"claude", "codex"} {
			if err := os.WriteFile(filepath.Join(bin, cmd), []byte("#!/bin/sh\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		f.s.PATH = bin + ":/usr/bin:/bin"
		text = placeholders.ReplaceAllFunc(text, func(w []byte) []byte {
			switch {
			case strings.Contains(string(w), "ADDR"):
				return []byte("127.0.0.1:9")
			case strings.Contains(string(w), "PORT"):
				return []byte("9")
			}
			return []byte(ph)
		})
		writeFile(t, f.contract, string(text))
		if _, err := rule.Entries(text); err != nil {
			continue
		}
		have, _ := rule.Entries(text)
		for n := 0; n < 30; n++ {
			var edits []Edit
			for e := 1 + rng.Intn(3); e > 0; e-- {
				k := keys[rng.Intn(len(keys))]
				if cur := have[k]; len(cur) > 0 && rng.Intn(2) == 0 {
					edits = append(edits, Edit{"remove", k, cur[rng.Intn(len(cur))]})
				} else if ask := strings.HasSuffix(k, "ask") || strings.HasSuffix(k, "ask_read"); ask && len(have[k]) > 0 && rng.Intn(3) == 0 {
					edits = append(edits, Edit{"never", k, have[k][rng.Intn(len(have[k]))]})
				} else {
					edits = append(edits, Edit{"add", k, pool[k][rng.Intn(len(pool[k]))]})
				}
			}
			c := f.ref(t, f.contract)
			p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: c.Ref, Base: c.Base, Edits: edits})
			if err != nil {
				t.Fatalf("%s %v: %v", filepath.Base(path), edits, err)
			}
			if p.Err != "" || !p.compared {
				continue // an edit the file or the compiler refuses is no preview
			}
			planned++
			where := fmt.Sprintf("%s %v", filepath.Base(path), edits)
			if len(p.facts) > 0 {
				read++
			}
			if d, _ := rule.CompiledDirection(p.rows); p.Direction != string(d) {
				t.Errorf("%s: the plan says %q, the compiled comparison %q", where, p.Direction, d)
			}
			if p.Direction != "narrows" && !p.NeedsAck {
				t.Errorf("%s: a %s change needs no acknowledgement", where, p.Direction)
			}
			for _, s := range p.Sentences {
				// Each sentence by its own family: where the comparison calls it widened or mixed, the sentence says that and
				// never "No change"; a fact may only add to it.
				if floor := string(sentenceDirection(p.rows, s.key)); floor != "narrows" && (s.Direction != floor || strings.HasPrefix(s.After, "No change")) {
					t.Errorf("%s: the comparison says %s for %s and the sentence says %q (%s)", where, floor, s.key, s.After, s.Direction)
				}
				if !strings.HasPrefix(s.After, "No change") {
					continue
				}
				same := sentenceUnchanged(p.rows, s.key)
				for _, fa := range append(slices.Clone(p.facts), p.placeFacts...) {
					same = same || (fa.Before.Verdict != agentdiff.Unknown && fa.Before.Verdict == fa.After.Verdict)
				}
				if !same {
					t.Errorf("%s: %q with no known equal fact and no unchanged family", where, s.After)
				}
			}
			changes := rawChanges(text, p.text)
			if len(changes) == 0 {
				continue
			}
			rest := f.s.restOf(p.text, f.proj)
			on := f.s.nowOptions(t.Context(), []string{runA2}, changes, f.proj, rest, p.allowedAfterFor(f.s))
			asText := f.s.nowOptions(t.Context(), []string{runA2}, changes, f.proj, rest, func(string, string, string) bool { return true })
			for _, o := range asText {
				if o.Block == "" {
					continue
				}
				if !hasOption(on, o.Change, o.Block) {
					t.Errorf("%s: the file's reading offers the block %s for %s and the compiled rules took it away", where, o.Block, o.Change)
				}
			}
		}
	}
	t.Logf("%d previews, %d with facts read", planned, read)
	if planned < 20 || read < planned/2 {
		t.Errorf("only %d of %d random edits were previewed with the facts read", read, planned)
	}
}

var placeholders = regexp.MustCompile(`@@[A-Z]+@@`)

func hasOption(opts []NowOption, change, block string) bool {
	for _, o := range opts {
		if o.Change == change && o.Block == block {
			return true
		}
	}
	return false
}
