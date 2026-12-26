// SPDX-License-Identifier: AGPL-3.0-only

package ledgertest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// FixtureRecords walks dir for .jsonl ledgers and returns each file's bytes by path and every non-empty line of all
// of them.
func FixtureRecords(t testing.TB, dir string) (files map[string][]byte, lines [][]byte) {
	t.Helper()
	files = map[string][]byte{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || filepath.Ext(path) != ".jsonl" {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = b
		for _, line := range bytes.Split(b, []byte{'\n'}) {
			if len(line) > 0 {
				lines = append(lines, line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files, lines
}

// WriteRecord writes content as the one-file record of a new run directory and returns the directory.
func WriteRecord(t testing.TB, content []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, chaincheck.OneFileName), content, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// SegmentedRecord writes content, whose lines end in a newline, as a run directory with one segment file per line.
func SegmentedRecord(t testing.TB, content []byte) string {
	t.Helper()
	dir := WriteRecord(t, content)
	SplitRecord(t, dir, bytes.Count(content, []byte{'\n'}))
	return dir
}

// RandomRecords calls check with rounds ledgers drawn from pool and from two respellings of every pool line (member
// order reversed, whitespace and an escaped kind name added; the second also escapes a value). Every third ledger
// holds lines of a newer version, every fifth starts with a malformed line, every fourth ends in a torn one.
func RandomRecords(seed int64, pool [][]byte, rounds int, check func(name string, content []byte)) {
	rng := rand.New(rand.NewSource(seed))
	variants := make([][]byte, 0, len(pool)*3)
	for _, line := range pool {
		variants = append(variants, line, Respell(line, false), Respell(line, true))
	}
	for round := range rounds {
		var lines [][]byte
		for range 1 + rng.Intn(70) {
			line := variants[rng.Intn(len(variants))]
			if round%3 == 0 && bytes.Contains(line, []byte(`"v":1`)) {
				line = bytes.Replace(line, []byte(`"v":1`), []byte(`"v":2`), 1)
			}
			lines = append(lines, line)
		}
		content := append(bytes.Join(lines, []byte{'\n'}), '\n')
		if round%5 == 1 {
			content = append([]byte("{\"v\":1,\n"), content...)
		}
		if round%4 == 0 {
			content = append(content, []byte(`{"v":1,"seq":99,"id":"`)...)
		}
		check(fmt.Sprintf("random ledger %d", round), content)
	}
}

// Respell writes line's members in reverse order with whitespace between the tokens and the name "kind" escaped, so
// that it is a line a prefilter must leave to the full decode. With valueEscape, the first lower-case letter of
// every string value is escaped too.
func Respell(line []byte, valueEscape bool) []byte {
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return line
	}
	var keys []string
	members := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return line
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return line
		}
		keys = append(keys, key)
		members[key] = value
	}
	for left, right := 0, len(keys)-1; left < right; left, right = left+1, right-1 {
		keys[left], keys[right] = keys[right], keys[left]
	}
	var out strings.Builder
	out.WriteString("{ ")
	for i, key := range keys {
		if i > 0 {
			out.WriteString(" , \t")
		}
		keyBytes, _ := json.Marshal(key)
		if key == "kind" {
			keyBytes = []byte(`"k\u0069nd"`)
		}
		value := bytes.Clone(members[key])
		if valueEscape {
			value = escapeFirstLetter(value)
		}
		out.Write(keyBytes)
		out.WriteString(" : ")
		out.Write(value)
	}
	out.WriteString(" } ")
	return []byte(out.String())
}

// escapeFirstLetter writes the first lower-case letter of a JSON string value as a \u escape.
func escapeFirstLetter(value []byte) []byte {
	if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
		return value
	}
	for i := 1; i < len(value)-1; i++ {
		if value[i] >= 'a' && value[i] <= 'z' {
			return append(append(bytes.Clone(value[:i]), fmt.Sprintf("\\u%04x", value[i])...), value[i+1:]...)
		}
	}
	return value
}
