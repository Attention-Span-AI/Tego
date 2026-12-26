// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// skimWants is the kind set a fold with a use for the payload of gap, ask and answer lines passes to SkimLine.
func skimWants(k Kind) bool { return k == KindGap || k == KindAsk || k == KindAnswer }

// checkSkim holds SkimLine to its one promise on line: when it accepts the line, Decode accepts it too and reads
// the same facts. It reports whether the line was accepted.
func checkSkim(t *testing.T, line []byte, decode func(Kind) bool) bool {
	t.Helper()
	sk, ok := SkimLine(line, decode)
	if !ok {
		return false
	}
	e, err := Decode(line)
	if err != nil {
		t.Fatalf("SkimLine accepted a line Decode refuses (%v):\n%s", err, line)
	}
	if e.Kind == KindRunStart || decode(e.Kind) {
		t.Fatalf("SkimLine accepted a %s line, whose payload the caller reads:\n%s", e.Kind, line)
	}
	step := 0
	if e.Attr != nil {
		step = e.Attr.Step
	}
	if sk.Seq != e.Seq || sk.Run != e.Run || sk.Agent != e.Agent || sk.PID != e.PID || sk.Rule != e.Rule ||
		sk.Verdict != e.Verdict || sk.Authority != e.Authority || sk.Reason != e.Reason {
		t.Fatalf("SkimLine read %+v, Decode read seq %d run %q agent %q pid %d rule %q verdict %q authority %q reason %q:\n%s",
			sk, e.Seq, e.Run, e.Agent, e.PID, e.Rule, e.Verdict, e.Authority, e.Reason, line)
	}
	if sk.Kind != e.Kind || sk.MonoNS != e.MonoNS || sk.TS != e.TS || sk.Step != step {
		t.Fatalf("SkimLine read %+v, Decode read kind %q mono_ns %d ts %v step %d:\n%s", sk, e.Kind, e.MonoNS, e.TS, step, line)
	}
	f := sk.FoldEvent()
	if f.Kind != e.Kind || f.TS != e.TS || f.MonoNS != e.MonoNS || f.Seq != e.Seq || f.Run != e.Run || f.Agent != e.Agent ||
		f.PID != e.PID || f.Rule != e.Rule || f.Verdict != e.Verdict || f.Authority != e.Authority || f.Reason != e.Reason ||
		(f.Attr == nil) != (step == 0) || f.Attr != nil && f.Attr.Step != step || f.Payload != nil {
		t.Fatalf("FoldEvent gave %+v, Decode read %+v:\n%s", f, e, line)
	}
	var p DecisionPayload
	wantStep, wantTool := 0, false
	if e.Kind == KindDecision {
		if err := e.DecodePayload(&p); err != nil {
			t.Fatalf("SkimLine accepted a decision whose payload does not decode (%v):\n%s", err, line)
		}
		wantStep, wantTool = p.Step, p.Tool != "" || p.ToolUseID != ""
	}
	if sk.DecisionStep != wantStep || sk.DecisionTool != wantTool {
		t.Fatalf("SkimLine read decision step %d tool %t, the payload decodes step %d tool %t:\n%s",
			sk.DecisionStep, sk.DecisionTool, wantStep, wantTool, line)
	}
	return true
}

// skimCorpus is every line of the fixture ledgers, and an event of each fixture payload fragment written by the
// codec on the run fixture's common fields.
func skimCorpus(t *testing.T) [][]byte {
	t.Helper()
	var lines [][]byte
	err := filepath.Walk(fixturesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		switch filepath.Ext(path) {
		case ".jsonl":
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, l := range bytes.Split(b, []byte{'\n'}) {
				if len(l) > 0 {
					lines = append(lines, l)
				}
			}
		case ".json":
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var d struct {
				Kind    Kind            `json:"kind"`
				Minor   *int            `json:"minor"`
				Payload json.RawMessage `json:"payload"`
			}
			if json.Unmarshal(b, &d) != nil || d.Kind == "" || len(d.Payload) == 0 {
				return nil
			}
			base := readFixture(t, "run-fixture.jsonl")[3]
			e := *base
			e.Kind, e.Payload = d.Kind, d.Payload
			if e.Kind.IsAction() {
				e.Attr = &Attribution{Thread: "t1", Step: 3, Confidence: ConfidenceLikely, Method: MethodTime}
			} else {
				e.Attr = nil
			}
			minor := 0
			if d.Minor != nil {
				minor = *d.Minor
			}
			if line, err := e.MarshalLineAt(minor); err == nil {
				lines = append(lines, line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// TestSkimLineAgreesWithDecode: whatever line SkimLine accepts, Decode accepts and reads the same facts from.
// The lines are every fixture line, an event of every fixture payload, lines spelled the way a writer does not
// spell them (spaces, other key order, escaped and upper-case keys, duplicate keys, other types), and many byte-level
// mutations of all of those. SkimLine refusing a line is never a failure: the caller decodes it. That it accepts
// the lines a writer emits is held too, or the equality would be an empty promise.
func TestSkimLineAgreesWithDecode(t *testing.T) {
	corpus := skimCorpus(t)
	if len(corpus) < 200 {
		t.Fatalf("only %d corpus lines", len(corpus))
	}
	rng := rand.New(rand.NewSource(11))
	none := func(Kind) bool { return false }
	var written, writtenAccepted, mutated, mutatedAccepted int
	for _, decode := range []func(Kind) bool{none, skimWants} {
		for _, line := range corpus {
			e, err := Decode(line)
			ok := checkSkim(t, line, decode)
			if err == nil && e.Kind != KindRunStart && !decode(e.Kind) {
				written++
				if ok {
					writtenAccepted++
				} else {
					t.Logf("refused: %.300s", line)
				}
			}
			for range 40 {
				m := mutateLine(rng, line)
				mutated++
				if checkSkim(t, m, decode) {
					mutatedAccepted++
				}
			}
		}
	}
	for _, line := range oddLines(t) {
		checkSkim(t, line, skimWants)
	}
	t.Logf("%d of %d decodable corpus lines accepted, %d mutations of which %d accepted", writtenAccepted, written, mutated, mutatedAccepted)
	if writtenAccepted != written {
		t.Errorf("SkimLine accepted only %d of %d decodable corpus lines: the lines a writer emits must take the fast path", writtenAccepted, written)
	}
	if mutatedAccepted == 0 || mutatedAccepted == mutated {
		t.Errorf("%d of %d mutations accepted: the mutations must produce both kinds of line", mutatedAccepted, mutated)
	}
}

// TestSkimLineReadsStringValuesAndNumbersAsDecodeDoes holds the fields SkimLine unquotes and parses itself to
// Decode, on lines in the writer's own spelling whose values are the hard cases.
func TestSkimLineReadsStringValuesAndNumbersAsDecodeDoes(t *testing.T) {
	accepted := 0
	for _, line := range valueLines(t) {
		if checkSkim(t, line, skimWants) {
			accepted++
		}
	}
	if accepted < 60 {
		t.Errorf("SkimLine accepted only %d of the lines with unusual values: they must reach its own unquote", accepted)
	}
}

// oddLines are lines one writer's spelling or a hand edit could make, each a way a prefilter could read a line
// differently from Decode.
func oddLines(t *testing.T) [][]byte {
	t.Helper()
	var base, dec string // a canonical fs line with a stepped attribution, and a decision line
	for _, l := range readFixtureLines(t) {
		if base == "" && bytes.Contains(l, []byte(`"kind":"fs"`)) && bytes.Contains(l, []byte(`"step":`)) {
			base = string(l)
		}
		if dec == "" && bytes.Contains(l, []byte(`"kind":"decision"`)) {
			dec = string(l)
		}
	}
	var out [][]byte
	add := func(s string) { out = append(out, []byte(s)) }
	rep := func(s, old, new string) string {
		if !strings.Contains(s, old) {
			t.Fatalf("%q is not in %s", old, s)
		}
		return strings.Replace(s, old, new, 1)
	}
	add(rep(base, `"pid":`, `"pid" : `))                           // space before a colon
	add(rep(base, `,"tid":`, `, "tid":`))                          // space after a comma
	add(rep(base, `{"v":1,`, `{"v":1,"pid":1,`))                   // a key twice, the first out of order
	add(rep(base, `"kind":"fs"`, `"kind":"f\u0073"`))              // the kind escaped
	add(rep(base, `"pid":`, `"p\u0069d":`))                        // a common key escaped
	add(rep(base, `"mono_ns":`, `"mono_ns":-`))                    // a negative mono_ns
	add(rep(base, `"cgroup":`, `"cgroup":"x","cgroup":`))          // a duplicate common key
	add(rep(base, `"attribution":{`, `"attribution":{"step":1,`))  // a duplicate attribution key
	add(rep(base, `"attribution":{`, `"attribution":{"Step":99,`)) // an attribution key in other letters
	add(rep(base, `"attribution":{`, `"attribution":{"step":"7","x":`))
	add(strings.TrimSuffix(base, "}") + `,"attribution":null}`)      // an attribution after the payload
	add(strings.TrimSuffix(base, "}") + `,"zzz":1,"zzz":2}`)         // a duplicate payload key
	add(strings.TrimSuffix(base, "}") + `,"aaa":1}`)                 // payload keys out of order
	add(strings.TrimSuffix(base, "}") + `,"pid":4}`)                 // a payload key that is a common key
	add(strings.TrimSuffix(base, "}") + ",\"k\xfe\":1,\"k\xff\":2}") // keys that are one key once repaired (E18)
	add(strings.TrimSuffix(base, "}") + `,"z\u0062c":1,"zbc":2}`)    // one key twice, once escaped
	add(strings.TrimSuffix(base, "}") + ",\"\u00e9\":1}")            // a key escaped in a payload
	add(rep(base, `"verdict":`, `"verdict":"allow","verdict":`))     // an optional common key twice
	add(rep(base, `"rule":`, `"verdict":"allow","rule":`))           // optional common keys out of order
	for _, v := range []string{`2`, `0`, `"1"`, `1.0`, `10`, `-1`, `null`} {
		add(rep(base, `"v":1`, `"v":`+v)) // another version, or a v that is not the integer 1
	}
	add(base + " ")
	add(" " + base)
	add(base + "\r")
	add(strings.TrimSuffix(base, "}"))
	add(base + base)
	add("")
	add("{}")
	add(`{"v":1,"seq":0}`)
	if dec != "" {
		add(rep(dec, `"step":1`, `"step":"1"`))
		add(rep(dec, `"step":1`, `"Step":1`))
		add(rep(strings.Replace(dec, `"step":1,`, ``, 1), `"input_hash":`, `"Step":1,"input_hash":`)) // sorted, and the same field once folded
		add(rep(strings.Replace(dec, `"tool":"bash",`, ``, 1), `"input_hash":`, `"TOOL":"bash","input_hash":`))
		add(rep(dec, `"step":1`, `"step":1.0`))
		add(rep(dec, `"step":1`, `"step":1e0`))
		add(rep(dec, `"step":1`, `"step":99999999999999999999`))
		add(rep(dec, `"tool":"bash"`, `"tool":null`))
		add(rep(dec, `"tool":"bash"`, `"tool":7`))
		add(rep(dec, `"tool":"bash"`, `"tool":""`))
		add(rep(dec, `"text":false`, `"text":"false"`))
		add(rep(dec, `"text":false`, `"text":null`))
		add(rep(dec, `"tool":"bash"`, `"TOOL":"bash"`))
		add(rep(dec, `"tool":"bash"`, `"tool_use_id":"x","tool":"bash"`))
		add(rep(dec, `"unparsed":false`, `"unparsed":false,"why":["a"]`))
		add(rep(dec, `"unparsed":false`, `"unparsed":false,"zz":{"a":1,"a":2}`)) // a repeated key inside a value
		add(rep(dec, `"unparsed":false`, `"unparsed":false,"zz":"\ud800"`))      // a lone surrogate
		add(rep(dec, `"unparsed":false`, `"unparsed":false,"zz":[1, 2 ,3]`))     // spaces inside a value
	}
	return out
}

// valueLines are canonical lines (every key where a writer puts it) whose run, agent, rule, verdict, authority and
// reason hold an escape, an empty string, a long value or bytes that are not UTF-8, and whose seq and pid hold
// edge numbers. They are the lines on which SkimLine's own unquote and number reading, not the fallback, give
// the answer.
func valueLines(t *testing.T) [][]byte {
	t.Helper()
	var base string
	for _, l := range readFixtureLines(t) {
		if bytes.Contains(l, []byte(`"kind":"fs"`)) && bytes.Contains(l, []byte(`"authority":"rule",`)) {
			base = strings.Replace(string(l), `"authority":"rule",`, `"authority":"rule","reason":"r",`, 1)
			break
		}
	}
	if base == "" {
		t.Fatal("no fs fixture line with an authority")
	}
	values := []string{`""`, `"\u00e9"`, `"\"q\""`, `"a\\b"`, `"a\/b"`, `"\u0000"`, `"\ud83d\ude00"`, `"\ud800"`, `"\ud800x"`,
		"\"\xff\"", "\"a\xc3\"", "\"\xed\xa0\x80\"", `"line\nbreak"`, "\"raw\ttab\"", "\"\u2028\"",
		`"` + strings.Repeat("a", 100000) + `"`, `"` + strings.Repeat(`\u00e9`, 20000) + `"`}
	var out [][]byte
	for _, key := range []string{"run", "agent", "rule", "verdict", "authority", "reason"} {
		i := strings.Index(base, `"`+key+`":"`)
		j := i + len(key) + 3
		end := j + 1 + strings.IndexByte(base[j+1:], '"')
		for _, v := range values {
			out = append(out, []byte(base[:j]+v+base[end+1:]))
		}
	}
	for _, key := range []string{`"seq":2`, `"pid":48212`} {
		for _, n := range []string{`0`, `-0`, `-5`, `4294967296`, `9223372036854775807`, `9223372036854775808`,
			`18446744073709551615`, `18446744073709551616`, `1e3`, `1.0`, `007`, `"7"`} {
			out = append(out, []byte(strings.Replace(base, key, key[:strings.IndexByte(key, ':')+1]+n, 1)))
		}
	}
	return out
}

// readFixtureLines is the run fixture's lines.
func readFixtureLines(t *testing.T) [][]byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixturesDir, "run-fixture.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSuffix(b, []byte{'\n'}), []byte{'\n'})
}

// mutBytes are the bytes a mutation writes: structure, whitespace, an escape, a NUL, a byte that is not UTF-8, and
// characters of a number.
const mutBytes = " \t\"\\,:{}[]\x00\xffa0-e."

// mutateLine applies one to three edits of the kinds a corrupt ledger or a foreign writer makes.
func mutateLine(rng *rand.Rand, line []byte) []byte {
	out := append([]byte(nil), line...)
	for range 1 + rng.Intn(3) {
		if len(out) == 0 {
			return out
		}
		i := rng.Intn(len(out))
		switch rng.Intn(11) {
		case 0:
			out = append(out[:i], out[i+1:]...)
		case 1:
			out[i] = mutBytes[rng.Intn(len(mutBytes))]
		case 2:
			c := mutBytes[rng.Intn(len(mutBytes))]
			out = append(out[:i], append([]byte{c}, out[i:]...)...)
		case 3:
			if i+1 < len(out) {
				out[i], out[i+1] = out[i+1], out[i]
			}
		case 4:
			out = out[:i]
		case 5: // spaces after separators
			out = bytes.Replace(out, []byte(`","`), []byte(`", "`), 1+rng.Intn(3))
		case 6: // a field copied after another
			out = copyField(rng, out)
		case 7: // two fields swapped
			out = swapFields(rng, out)
		case 8: // a value replaced
			out = replaceValue(rng, out)
		case 9: // a key spelled in other letters or escaped
			out = respellKey(rng, out)
		case 10: // a span repeated
			j := i + rng.Intn(min(20, len(out)-i))
			out = append(out[:j], append(append([]byte(nil), out[i:j]...), out[j:]...)...)
		}
	}
	return out
}

// fieldStarts are the offsets of the `,"` that start the fields after the first of a line.
func fieldStarts(line []byte) []int {
	var at []int
	for i := 0; i+1 < len(line); i++ {
		if line[i] == ',' && line[i+1] == '"' {
			at = append(at, i)
		}
	}
	return at
}

func copyField(rng *rand.Rand, line []byte) []byte {
	at := fieldStarts(line)
	if len(at) < 2 {
		return line
	}
	k := rng.Intn(len(at) - 1)
	field := line[at[k]:at[k+1]]
	p := at[rng.Intn(len(at))]
	return append(append(append([]byte(nil), line[:p]...), field...), line[p:]...)
}

func swapFields(rng *rand.Rand, line []byte) []byte {
	at := fieldStarts(line)
	if len(at) < 3 {
		return line
	}
	k := rng.Intn(len(at) - 2)
	a, b, c := at[k], at[k+1], at[k+2]
	return append(append(append(append([]byte(nil), line[:a]...), line[b:c]...), line[a:b]...), line[c:]...)
}

func replaceValue(rng *rand.Rand, line []byte) []byte {
	at := fieldStarts(line)
	if len(at) == 0 {
		return line
	}
	p := at[rng.Intn(len(at))]
	colon := bytes.IndexByte(line[p:], ':')
	if colon < 0 {
		return line
	}
	start := p + colon + 1
	end := start
	for end < len(line) && line[end] != ',' && line[end] != '}' {
		end++
	}
	repl := []string{`null`, `true`, `1.5`, `"x"`, `-1`, `1e2`, `""`, `[]`, `{}`, `"a\"b"`, `"\u00e9"`, `01`}[rng.Intn(12)]
	return append(append(append([]byte(nil), line[:start]...), repl...), line[end:]...)
}

func respellKey(rng *rand.Rand, line []byte) []byte {
	at := fieldStarts(line)
	if len(at) == 0 {
		return line
	}
	p := at[rng.Intn(len(at))] + 2
	end := bytes.IndexByte(line[p:], '"')
	if end <= 0 {
		return line
	}
	key := line[p : p+end]
	var spelled string
	if rng.Intn(2) == 0 {
		spelled = strings.ToUpper(string(key))
	} else {
		spelled = fmt.Sprintf(`\u%04x%s`, key[0], key[1:])
	}
	return append(append(append([]byte(nil), line[:p]...), spelled...), line[p+end:]...)
}
