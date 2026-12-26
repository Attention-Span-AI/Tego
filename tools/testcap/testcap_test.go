// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// stream builds a `go test -json` stream from events.
type stream struct{ b strings.Builder }

func (s *stream) add(e event) *stream {
	line, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	s.b.Write(line)
	s.b.WriteByte('\n')
	return s
}

func (s *stream) out(pkg, test, text string) *stream {
	return s.add(event{Action: "output", Package: pkg, Test: test, Output: text})
}

func (s *stream) run(pkg, test string) *stream {
	return s.add(event{Action: "run", Package: pkg, Test: test})
}

func (s *stream) end(action, pkg, test string, secs float64) *stream {
	return s.add(event{Action: action, Package: pkg, Test: test, Elapsed: &secs})
}

func (s *stream) raw(text string) *stream {
	s.b.WriteString(text)
	return s
}

// capturing runs testcap over in with args and returns the folder it wrote, the status and the diagnostics.
func capturing(t *testing.T, in string, args ...string) (dir string, code int, diag string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "cap")
	var errb bytes.Buffer
	code = run(append([]string{"-dir", dir}, args...), strings.NewReader(in), &errb)
	return dir, code, errb.String()
}

func read(t *testing.T, path ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(path...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(path ...string) bool {
	_, err := os.Stat(filepath.Join(path...))
	return err == nil
}

func mustContain(t *testing.T, what, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, got)
		}
	}
}

func TestPassingRunLeavesATimingTableAndNoFailure(t *testing.T) {
	var s stream
	s.run("m/a", "TestOne").out("m/a", "TestOne", "=== RUN   TestOne\n").out("m/a", "TestOne", "--- PASS: TestOne (0.20s)\n").end("pass", "m/a", "TestOne", 0.2)
	s.out("m/a", "", "PASS\n").out("m/a", "", "ok  \tm/a\t0.210s\n").end("pass", "m/a", "", 0.21)
	dir, code, _ := capturing(t, s.b.String())
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := read(t, dir, "timing.tsv"); got != "package\ttest\tresult\tseconds\nm/a\tTestOne\tpass\t0.200\nm/a\t-\tpass\t0.210\n" {
		t.Errorf("timing.tsv:\n%s", got)
	}
	if got := read(t, dir, "failures", "INDEX.txt"); got != "" {
		t.Errorf("INDEX.txt of a passing run: %q", got)
	}
	mustContain(t, "slowest.txt", read(t, dir, "slowest.txt"), "0.200s  m/a TestOne (pass)", "0.210s  m/a (pass)")
}

func TestFailedTestKeepsItsWholeOutput(t *testing.T) {
	var s stream
	s.run("m/a", "TestBad").out("m/a", "TestBad", "=== RUN   TestBad\n").out("m/a", "TestBad", "    x_test.go:5: first\n").
		out("m/a", "TestBad", "    x_test.go:6: second\n").out("m/a", "TestBad", "--- FAIL: TestBad (0.01s)\n").end("fail", "m/a", "TestBad", 0.01)
	s.run("m/a", "TestGood").out("m/a", "TestGood", "--- PASS: TestGood (0.00s)\n").end("pass", "m/a", "TestGood", 0)
	s.out("m/a", "", "FAIL\n").out("m/a", "", "FAIL\tm/a\t0.020s\n").end("fail", "m/a", "", 0.02)
	dir, code, _ := capturing(t, s.b.String())
	if code != 0 {
		t.Fatalf("testcap decides nothing: exit %d", code)
	}
	file := read(t, dir, "failures", "m_a", "TestBad.txt")
	mustContain(t, "TestBad.txt", file, "testcap: test TestBad", "result: fail, 0.010s", "=== RUN   TestBad\n    x_test.go:5: first\n    x_test.go:6: second\n--- FAIL: TestBad (0.01s)\n")
	if exists(dir, "failures", "m_a", "TestGood.txt") {
		t.Error("a passed test got a failure file")
	}
	if got := read(t, dir, "failures", "INDEX.txt"); got != "fail\tm/a\tTestBad\tfailures/m_a/TestBad.txt\n" {
		t.Errorf("INDEX.txt:\n%s", got)
	}
	if exists(dir, "failures", "m_a", "_package.txt") {
		t.Error("a package whose failure its failed test explains got a second copy of its output")
	}
}

// A package that fails with no failed test (TestMain exits non-zero after the tests passed) is explained by its output.
func TestAFailedPackageWithNoFailedTestKeepsItsOutput(t *testing.T) {
	var s stream
	s.out("m/a", "", "in main\n").run("m/a", "TestQuiet").end("pass", "m/a", "TestQuiet", 0).out("m/a", "", "PASS\n").
		out("m/a", "", "FAIL\tm/a\t0.1s\n").end("fail", "m/a", "", 0.1)
	dir, _, _ := capturing(t, s.b.String())
	mustContain(t, "_package.txt", read(t, dir, "failures", "m_a", "_package.txt"), "in main\n", "FAIL\tm/a\t0.1s\n")
}

func TestSubtestFailureKeepsParentAndSubtest(t *testing.T) {
	var s stream
	s.run("m/a", "TestP").out("m/a", "TestP", "    p_test.go:1: parent log\n")
	s.run("m/a", "TestP/one").out("m/a", "TestP/one", "    p_test.go:2: one failed\n").out("m/a", "TestP/one", "--- FAIL: TestP/one (0.01s)\n").end("fail", "m/a", "TestP/one", 0.01)
	s.run("m/a", "TestP/two").out("m/a", "TestP/two", "    p_test.go:3: two fine\n").out("m/a", "TestP/two", "--- PASS: TestP/two (0.00s)\n").end("pass", "m/a", "TestP/two", 0)
	s.out("m/a", "TestP", "--- FAIL: TestP (0.02s)\n").end("fail", "m/a", "TestP", 0.02)
	s.out("m/a", "", "FAIL\n").out("m/a", "", "FAIL\tm/a\t0.03s\n").end("fail", "m/a", "", 0.03)
	dir, _, _ := capturing(t, s.b.String())
	mustContain(t, "TestP/one file", read(t, dir, "failures", "m_a", "TestP_one.txt"), "one failed")
	parent := read(t, dir, "failures", "m_a", "TestP.txt")
	mustContain(t, "TestP file", parent, "parent log", "one failed", "two fine")
	if exists(dir, "failures", "m_a", "TestP_two.txt") {
		t.Error("the subtest that passed got a failure file")
	}
}

func TestParallelSubtestsKeepTheirOwnOutput(t *testing.T) {
	var s stream
	s.run("m/a", "TestP").run("m/a", "TestP/a").run("m/a", "TestP/b")
	s.out("m/a", "TestP/b", "    p_test.go:9: b says\n").out("m/a", "TestP/a", "    p_test.go:9: a says\n")
	s.out("m/a", "TestP/a", "--- FAIL: TestP/a (0.01s)\n").end("fail", "m/a", "TestP/a", 0.01)
	s.out("m/a", "TestP/b", "--- FAIL: TestP/b (0.02s)\n").end("fail", "m/a", "TestP/b", 0.02)
	s.out("m/a", "TestP", "--- FAIL: TestP (0.02s)\n").end("fail", "m/a", "TestP", 0.02).end("fail", "m/a", "", 0.03)
	dir, _, _ := capturing(t, s.b.String())
	a, b := read(t, dir, "failures", "m_a", "TestP_a.txt"), read(t, dir, "failures", "m_a", "TestP_b.txt")
	if !strings.Contains(a, "a says") || strings.Contains(a, "b says") || !strings.Contains(b, "b says") || strings.Contains(b, "a says") {
		t.Errorf("a:\n%s\nb:\n%s", a, b)
	}
}

func TestPackageTimeoutNamesTheRunningTests(t *testing.T) {
	var s stream
	s.run("m/slow", "TestDone").out("m/slow", "TestDone", "--- PASS: TestDone (0.10s)\n").end("pass", "m/slow", "TestDone", 0.1)
	s.run("m/slow", "TestHang").out("m/slow", "TestHang", "=== RUN   TestHang\n")
	s.run("m/slow", "TestHang/sub")
	s.out("m/slow", "", "panic: test timed out after 1s\n\trunning tests:\n\t\tTestHang (1s)\n\ngoroutine 1 [running]:\n")
	s.out("m/slow", "", "FAIL\tm/slow\t1.005s\n").end("fail", "m/slow", "", 1.005)
	dir, code, _ := capturing(t, s.b.String())
	if code != 0 {
		t.Errorf("exit %d", code)
	}
	pkgFile := read(t, dir, "failures", "m_slow", "_package.txt")
	mustContain(t, "_package.txt", pkgFile, "had begun and not ended", "TestHang, TestHang/sub", "the test binary timed out", "goroutine 1 [running]:")
	mustContain(t, "TestHang.txt", read(t, dir, "failures", "m_slow", "TestHang.txt"), "unfinished", "=== RUN   TestHang\n")
	tsv := read(t, dir, "timing.tsv")
	mustContain(t, "timing.tsv", tsv, "m/slow\tTestDone\tpass\t0.100\n", "m/slow\tTestHang\tunfinished\t-\n", "m/slow\t-\tfail\t1.005\n")
	if strings.Contains(read(t, dir, "slowest.txt"), "TestHang") {
		t.Error("a test that never ended is ranked by its seconds")
	}
}

// go test -json attributes the whole dump of a timed-out binary to the last test it started (the stream of go 1.27 over
// a test that sleeps past -timeout), not to the package.
func TestTimeoutDumpAttributedToTheLastStartedSubtest(t *testing.T) {
	var s stream
	s.run("m/slow", "TestHang").out("m/slow", "TestHang", "=== RUN   TestHang\n")
	s.run("m/slow", "TestHang/sub").out("m/slow", "TestHang/sub", "=== RUN   TestHang/sub\n")
	s.out("m/slow", "TestHang/sub", "panic: test timed out after 1s\n\trunning tests:\n\t\tTestHang (1s)\n\t\tTestHang/sub (1s)\n\ngoroutine 1 [running]:\n")
	s.out("m/slow", "", "FAIL\tm/slow\t1.005s\n").end("fail", "m/slow", "", 1.005)
	dir, _, _ := capturing(t, s.b.String())
	mustContain(t, "_package.txt", read(t, dir, "failures", "m_slow", "_package.txt"), "TestHang, TestHang/sub", "the test binary timed out", "goroutine 1 [running]:")
	mustContain(t, "TestHang.txt", read(t, dir, "failures", "m_slow", "TestHang.txt"), "unfinished", "panic: test timed out after 1s")
}

func TestBuildFailureHasNoTestEvents(t *testing.T) {
	var s stream
	s.add(event{Action: "build-output", ImportPath: "m/b [m/b.test]", Output: "# m/b [m/b.test]\n"})
	s.add(event{Action: "build-output", ImportPath: "m/b [m/b.test]", Output: "b_test.go:3:1: undefined: x\n"})
	s.add(event{Action: "build-fail", ImportPath: "m/b [m/b.test]"})
	s.out("m/b", "", "FAIL\tm/b [build failed]\n").add(event{Action: "fail", Package: "m/b", FailedBuild: "m/b [m/b.test]", Elapsed: new(float64)})
	dir, _, _ := capturing(t, s.b.String())
	mustContain(t, "_package.txt", read(t, dir, "failures", "m_b", "_package.txt"), "b_test.go:3:1: undefined: x", "FAIL\tm/b [build failed]")
	mustContain(t, "timing.tsv", read(t, dir, "timing.tsv"), "m/b\t-\tfail\t0.000\n")
}

func TestCutStreamMarksTheUnfinishedPackage(t *testing.T) {
	var s stream
	s.run("m/a", "TestOne").out("m/a", "TestOne", "=== RUN   TestOne\n").out("m/a", "TestOne", "    a_test.go:1: so far\n")
	in := s.b.String() + `{"Action":"output","Package":"m/a","Test":"TestOne","Outp`
	dir, code, diag := capturing(t, in)
	if code != 0 {
		t.Fatalf("exit %d: a cut stream is not an error of the tool", code)
	}
	mustContain(t, "diagnostic", diag, "cut-off run", "m/a")
	mustContain(t, "timing.tsv", read(t, dir, "timing.tsv"), "m/a\tTestOne\tunfinished\t-\n", "m/a\t-\tunfinished\t-\n")
	mustContain(t, "TestOne.txt", read(t, dir, "failures", "m_a", "TestOne.txt"), "so far")
}

// Every package ended and only half a line remains: the run was cut after its last result, and the tool says so.
func TestAHalfLineAfterEveryPackageEndedIsStillACutStream(t *testing.T) {
	var s stream
	s.run("m/a", "TestOne").end("pass", "m/a", "TestOne", 0.2).end("pass", "m/a", "", 0.2)
	dir, code, diag := capturing(t, s.b.String()+`{"Action":"run","Package":"m/b","Te`)
	if code != 0 || !strings.Contains(diag, "cut-off run") || !strings.Contains(diag, "no package") {
		t.Errorf("exit %d, diagnostics %q", code, diag)
	}
	mustContain(t, "timing.tsv", read(t, dir, "timing.tsv"), "m/a\t-\tpass\t0.200\n")
}

func TestLinesThatAreNotEventsAreIgnored(t *testing.T) {
	var s stream
	s.raw("go: downloading example.com/x v1.0.0\n").raw("bytes \xff\xfe not utf-8\n").raw("{\"not\":\"an event\"}\n")
	s.run("m/a", "TestOne").end("pass", "m/a", "TestOne", 0.2).end("pass", "m/a", "", 0.2)
	dir, code, diag := capturing(t, s.b.String())
	if code != 0 || diag != "" {
		t.Errorf("exit %d, diagnostics %q", code, diag)
	}
	mustContain(t, "timing.tsv", read(t, dir, "timing.tsv"), "m/a\tTestOne\tpass\t0.200\n")
}

func TestInvalidUTF8InAnEventIsKeptAsTheStreamHasIt(t *testing.T) {
	in := "{\"Action\":\"output\",\"Package\":\"m/a\",\"Test\":\"TestX\",\"Output\":\"bad \xff byte\\n\"}\n" +
		"{\"Action\":\"fail\",\"Package\":\"m/a\",\"Test\":\"TestX\",\"Elapsed\":0.5}\n{\"Action\":\"fail\",\"Package\":\"m/a\",\"Elapsed\":0.5}\n"
	dir, code, _ := capturing(t, in)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	file := read(t, dir, "failures", "m_a", "TestX.txt")
	if !strings.Contains(file, "bad ") || !strings.Contains(file, " byte\n") {
		t.Errorf("TestX.txt:\n%q", file)
	}
}

func TestLabelAndAppendShareOneTable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cap")
	for i, label := range []string{"run1", "run2"} {
		var s stream
		s.run("m/a", "TestFlaky").out("m/a", "TestFlaky", "    f_test.go:1: failed "+label+"\n").out("m/a", "TestFlaky", "--- FAIL: TestFlaky (0.1s)\n").end("fail", "m/a", "TestFlaky", 0.1+float64(i)).end("fail", "m/a", "", 0.2)
		var errb bytes.Buffer
		if code := run([]string{"-dir", dir, "-label", label, "-append"}, strings.NewReader(s.b.String()), &errb); code != 0 {
			t.Fatalf("exit %d: %s", code, errb.String())
		}
	}
	if !strings.HasPrefix(read(t, dir, "timing.tsv"), "label\tpackage\ttest\tresult\tseconds\n") {
		t.Errorf("timing.tsv does not start with the labelled header:\n%s", read(t, dir, "timing.tsv"))
	}
	tsv := read(t, dir, "timing.tsv")
	mustContain(t, "timing.tsv", tsv, "run1\tm/a\tTestFlaky\tfail\t0.100\n", "run2\tm/a\tTestFlaky\tfail\t1.100\n")
	if strings.Count(tsv, "package\ttest\tresult\tseconds") != 1 {
		t.Errorf("the header is written again on append:\n%s", tsv)
	}
	if exists(dir, "slowest.txt") {
		t.Error("appending wrote a slowest.txt that ranks only the last stream")
	}
	mustContain(t, "run1 file", read(t, dir, "failures", "run1.m_a", "TestFlaky.txt"), "failed run1")
	mustContain(t, "run2 file", read(t, dir, "failures", "run2.m_a", "TestFlaky.txt"), "failed run2")
	if n := strings.Count(read(t, dir, "failures", "INDEX.txt"), "\n"); n != 2 {
		t.Errorf("INDEX.txt has %d lines, want 2 (the failed test of each run)", n)
	}
}

func TestATestThatRanTwiceKeepsEachRunsOwnOutput(t *testing.T) {
	var s stream
	for i := 1; i <= 2; i++ {
		round := string(rune('0' + i))
		s.run("m/a", "TestTwice").out("m/a", "TestTwice", "    t_test.go:1: round "+round+"\n").out("m/a", "TestTwice", "--- FAIL: TestTwice (0s)\n").end("fail", "m/a", "TestTwice", 0)
	}
	s.end("fail", "m/a", "", 0)
	dir, _, _ := capturing(t, s.b.String())
	first, second := read(t, dir, "failures", "m_a", "TestTwice.txt"), read(t, dir, "failures", "m_a", "TestTwice.2.txt")
	if !strings.Contains(first, "round 1") || strings.Contains(first, "round 2") || !strings.Contains(second, "round 2") || strings.Contains(second, "round 1") {
		t.Errorf("first:\n%s\nsecond:\n%s", first, second)
	}
}

// -count=2 over a test that passes once and fails once, with a parent and a subtest: the one file is the failed run's.
func TestOnlyTheFailedRunOfARepeatedTestIsKept(t *testing.T) {
	var s stream
	for i := 1; i <= 2; i++ {
		round := string(rune('0' + i))
		s.run("m/a", "TestP").run("m/a", "TestP/sub").out("m/a", "TestP/sub", "    p_test.go:1: sub round "+round+"\n")
		if i == 1 {
			s.out("m/a", "TestP/sub", "--- PASS: TestP/sub (0s)\n").end("pass", "m/a", "TestP/sub", 0).out("m/a", "TestP", "--- PASS: TestP (0s)\n").end("pass", "m/a", "TestP", 0)
			continue
		}
		s.out("m/a", "TestP/sub", "--- FAIL: TestP/sub (0s)\n").end("fail", "m/a", "TestP/sub", 0).out("m/a", "TestP", "--- FAIL: TestP (0s)\n").end("fail", "m/a", "TestP", 0)
	}
	s.end("fail", "m/a", "", 0)
	dir, _, _ := capturing(t, s.b.String())
	for _, name := range []string{"TestP.txt", "TestP_sub.txt"} {
		file := read(t, dir, "failures", "m_a", name)
		if !strings.Contains(file, "sub round 2") || strings.Contains(file, "sub round 1") {
			t.Errorf("%s:\n%s", name, file)
		}
	}
	if exists(dir, "failures", "m_a", "TestP.2.txt") {
		t.Error("a run that passed got a file")
	}
}

// The tool's work is linear in the events: a package in which thousands of tests fail is written in about the time of
// reading it. (A scan of every event for each failed test takes minutes here.)
func TestManyFailedTestsOfOnePackageAreWrittenInOnePass(t *testing.T) {
	var s stream
	const n = 10000
	var name string
	for i := 0; i < n; i++ {
		name = "TestN" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + strconv.Itoa(i)
		s.run("m/a", name).out("m/a", name, "    f_test.go:1: failed "+name+"\n").out("m/a", name, "--- FAIL: "+name+" (0s)\n").end("fail", "m/a", name, 0)
	}
	s.end("fail", "m/a", "", 1)
	dir, code, _ := capturing(t, s.b.String())
	if code != 0 || strings.Count(read(t, dir, "failures", "INDEX.txt"), "\n") != n {
		t.Fatalf("exit %d, %d INDEX lines", code, strings.Count(read(t, dir, "failures", "INDEX.txt"), "\n"))
	}
	mustContain(t, "the last test's file", read(t, dir, "failures", "m_a", name+".txt"), "failed "+name)
}

func TestFileNamesNeverMeet(t *testing.T) {
	c := &capture{}
	a, b := c.fileName("TestX/a b"), c.fileName("TestX/a_b")
	if a == b {
		t.Errorf("two different names share the file %q", a)
	}
	if got := c.fileName("TestPlain_1"); got != "TestPlain_1" {
		t.Errorf("a plain name changed: %q", got)
	}
	if long := c.fileName(strings.Repeat("x", 300)); len(long) > 140 {
		t.Errorf("a long name stays %d bytes", len(long))
	}
}

func TestUsage(t *testing.T) {
	var errb bytes.Buffer
	if code := run(nil, strings.NewReader(""), &errb); code != 2 || !strings.Contains(errb.String(), "usage:") {
		t.Errorf("no -dir: exit %d, %q", code, errb.String())
	}
	if code := run([]string{"-dir", t.TempDir(), "a-file"}, strings.NewReader(""), &errb); code != 2 {
		t.Errorf("a stream named on the command line: exit %d", code)
	}
}

// A log converted after the run (go tool test2json on a saved -test.v output) has no Elapsed: the seconds each test
// printed are used, and a package's, which nothing printed, stay unknown instead of reading as zero.
func TestSecondsComeFromTheSummaryLineWhenTheStreamHasNone(t *testing.T) {
	var s stream
	line := func(action, test, text string) {
		s.add(event{Action: "output", Package: "m/a", Test: test, Output: text})
		s.add(event{Action: action, Package: "m/a", Test: test})
	}
	s.add(event{Action: "run", Package: "m/a", Test: "TestSlow"})
	line("pass", "TestSlow", "--- PASS: TestSlow (12.34s)\n")
	s.add(event{Action: "run", Package: "m/a", Test: "TestP"})
	s.add(event{Action: "run", Package: "m/a", Test: "TestP/sub"})
	line("fail", "TestP/sub", "    --- FAIL: TestP/sub (2.50s)\n")
	line("fail", "TestP", "--- FAIL: TestP (2.60s)\n")
	s.add(event{Action: "fail", Package: "m/a"})
	dir, _, _ := capturing(t, s.b.String())
	tsv := read(t, dir, "timing.tsv")
	mustContain(t, "timing.tsv", tsv, "m/a\tTestSlow\tpass\t12.340\n", "m/a\tTestP/sub\tfail\t2.500\n", "m/a\tTestP\tfail\t2.600\n", "m/a\t-\tfail\t-\n")
	slow := read(t, dir, "slowest.txt")
	mustContain(t, "slowest.txt", slow, "12.340s  m/a TestSlow (pass)", "the 0 slowest of 0")
}
