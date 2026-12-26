// SPDX-License-Identifier: AGPL-3.0-only

package status

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
)

const fixturesDir = "../../../spec/record/v1/fixtures"

// fixtureLines is every line of every fixture ledger.
func fixtureLines(t *testing.T) (files map[string][]byte, lines [][]byte) {
	t.Helper()
	files = map[string][]byte{}
	err := filepath.Walk(fixturesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || filepath.Ext(path) != ".jsonl" {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = b
		for _, l := range bytes.Split(b, []byte{'\n'}) {
			if len(l) > 0 {
				lines = append(lines, l)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files, lines
}

// writeLedger writes content as a run's events.jsonl.
func writeLedger(t *testing.T, content []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), content, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// openLedger opens a run directory as DeriveDir does.
func openLedger(t *testing.T, dir string) *ledger.Reader {
	t.Helper()
	r, err := ledger.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	r.SkipNewerVersions()
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// requireSameDerive holds Derive, which skims the lines whose payload it does not read, to the fold that decodes
// every line: the same snapshot field for field (gap counts, the highest step, the last event and the last
// decision included) and the same error text, with the lock held and not, on two readers of one ledger.
func requireSameDerive(t *testing.T, name string, content []byte) (errored bool) {
	t.Helper()
	now := time.Date(2026, 9, 22, 9, 30, 0, 0, time.UTC)
	mono := WithMonoNow(func() uint64 { return 812_500_000_000 })
	dir := writeLedger(t, content)
	for _, held := range []bool{false, true} {
		want, wantErr := deriveFull(openLedger(t, dir), held, now, 0, mono)
		got, gotErr := Derive(openLedger(t, dir), held, now, 0, mono)
		if (wantErr == nil) != (gotErr == nil) || wantErr != nil && wantErr.Error() != gotErr.Error() {
			t.Fatalf("%s (lock held %t): the full fold's error is %v, Derive's is %v\n%.2000s", name, held, wantErr, gotErr, content)
		}
		if wantErr == nil && !reflect.DeepEqual(want, got) {
			t.Fatalf("%s (lock held %t): the snapshots differ\nfull fold: %+v\nDerive:    %+v\n%.2000s", name, held, want, got, content)
		}
		errored = wantErr != nil
	}
	return errored
}

// TestPrefilteredDeriveEqualsDerive: Derive reads the payload of a few kinds and skims the rest. Whatever the ledger
// holds, it must answer as the fold that decodes every line does, an error included. The ledgers are every fixture
// ledger, the run fixture repeated, and random ledgers of fixture lines in every kind, spelled as a writer
// spells them and as it does not (spaces, other key order, other letters in a key), with the decision's step and
// tool varied, newer-version lines, lines that do not decode and torn tails among them.
func TestPrefilteredDeriveEqualsDerive(t *testing.T) {
	files, pool := fixtureLines(t)
	for path, b := range files {
		requireSameDerive(t, path, b)
	}
	run := files[filepath.Join(fixturesDir, "run-fixture.jsonl")]
	requireSameDerive(t, "run fixture x3", bytes.Repeat(run, 3))
	requireSameDerive(t, "empty", nil)

	rng := rand.New(rand.NewSource(5))
	variants := variedLines(pool, rng)
	failed, answered := 0, 0
	for round := range 400 {
		var lines [][]byte
		dirty := rng.Intn(3) == 0 // a third of the ledgers hold lines that were cut or changed
		for range 1 + rng.Intn(70) {
			l := variants[rng.Intn(len(variants))]
			switch rng.Intn(12) {
			case 0:
				l = respell(l, rng, dirty)
			case 1:
				l = bytes.Replace(l, []byte(`"v":1`), []byte(`"v":2`), 1) // a newer binary's line
			case 2:
				if dirty {
					l = mutate(l, rng)
				}
			}
			lines = append(lines, l)
		}
		content := append(bytes.Join(lines, []byte{'\n'}), '\n')
		if rng.Intn(4) == 0 {
			content = append(content, `{"v":1,"seq":99,"id":"`...) // a torn tail
		}
		if requireSameDerive(t, fmt.Sprintf("random ledger %d", round), content) {
			failed++
		} else {
			answered++
		}
	}
	t.Logf("random ledgers: %d answered, %d refused with the same error", answered, failed)
	if failed < 20 || answered < 150 {
		t.Errorf("%d answered and %d refused: the random ledgers must hold both", answered, failed)
	}
}

var (
	stepRE      = regexp.MustCompile(`"step":\d+`)
	toolRE      = regexp.MustCompile(`"tool":"[^"]*",`)
	toolUseIDRE = regexp.MustCompile(`"tool_use_id":"[^"]*"`)
)

// variedLines is the pool with each decision line also written with other steps, without its tool, without its
// tool and with an empty tool_use_id, and each line with a stepped attribution also with another step.
func variedLines(pool [][]byte, rng *rand.Rand) [][]byte {
	out := append([][]byte(nil), pool...)
	for _, l := range pool {
		if bytes.Contains(l, []byte(`"kind":"decision"`)) {
			noTool := toolRE.ReplaceAll(l, nil)
			out = append(out,
				stepRE.ReplaceAll(l, []byte(fmt.Sprintf(`"step":%d`, rng.Intn(40)))),
				noTool,
				toolUseIDRE.ReplaceAll(noTool, []byte(`"tool_use_id":""`)),
				toolUseIDRE.ReplaceAll(l, []byte(`"tool_use_id":""`)))
		}
		if bytes.Contains(l, []byte(`"attribution":{`)) && bytes.Contains(l, []byte(`"step":`)) {
			out = append(out, stepRE.ReplaceAll(l, []byte(fmt.Sprintf(`"step":%d`, rng.Intn(40)))))
		}
	}
	return out
}

// respell writes line with the same fields in another key order and with spaces, as a writer that is not this
// one's might, and with a key in capitals when upper is set, which Decode does not read as that key.
func respell(line []byte, rng *rand.Rand, upper bool) []byte {
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return line
	}
	type member struct {
		key string
		val json.RawMessage
	}
	var ms []member
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return line
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return line
		}
		ms = append(ms, member{key, v})
	}
	if rng.Intn(2) == 0 {
		rng.Shuffle(len(ms), func(i, j int) { ms[i], ms[j] = ms[j], ms[i] })
	}
	sep := []string{",", ", ", " ,", ",\t"}[rng.Intn(4)]
	colon := []string{":", ": ", " : "}[rng.Intn(3)]
	var b strings.Builder
	b.WriteString("{")
	for i, m := range ms {
		if i > 0 {
			b.WriteString(sep)
		}
		key := m.key
		if upper && rng.Intn(15) == 0 {
			key = strings.ToUpper(key)
		}
		fmt.Fprintf(&b, "%q%s%s", key, colon, m.val)
	}
	b.WriteString("}")
	return []byte(b.String())
}

// mutate changes a byte or two of line, or cuts it short.
func mutate(line []byte, rng *rand.Rand) []byte {
	out := append([]byte(nil), line...)
	if len(out) == 0 {
		return out
	}
	i := rng.Intn(len(out))
	switch rng.Intn(4) {
	case 0:
		out[i] = "x \":,{}0"[rng.Intn(8)]
	case 1:
		out = append(out[:i], out[i+1:]...)
	case 2:
		out = out[:i]
	case 3:
		out = append(out[:i], append([]byte(`,"step":"x"`), out[i:]...)...)
	}
	return out
}
