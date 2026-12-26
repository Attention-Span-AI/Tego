// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// roleVar makes this test binary, started again, the program under test: run may replace its process with the test binary.
const roleVar = "TEGO_TESTSHARD_TEST_ROLE"

func TestMain(m *testing.M) {
	if os.Getenv(roleVar) != "" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// fakeBinary answers -test.list with ten names and a line that is none, and otherwise prints the flags it was given. The
// part that holds TestBad fails when the file "bad" lies beside it.
const fakeBinary = `#!/bin/sh
if [ "$1" = -test.list=. ]; then printf 'TestA\nTestB\nTestC\nTestBad\nFuzzE\nExampleF\nTestG\nTestH\nTestI\nTestJ\nsetup said this\n'; exit 0; fi
echo "begin $*"
echo "to standard error" >&2
case "$*" in *TestBad*) [ ! -e "${0%/*}/bad" ] || { echo "--- FAIL: TestBad"; exit 3; } ;; esac
echo "end"
`

// shardFix is a module with a table that splits its package x/long in three, and a fake test binary.
type shardFix struct{ root, table, binary, slots string }

func newShardFix(t *testing.T) shardFix {
	t.Helper()
	root := t.TempDir()
	f := shardFix{root: root, table: filepath.Join(root, "shards.txt"), binary: filepath.Join(root, "bin", "long.test"), slots: filepath.Join(root, "slots")}
	for path, text := range map[string]string{
		filepath.Join(root, "go.mod"): "module example.test/m\n",
		f.table:                       "# the packages to split\n\nx/long 3 # 900 s\n",
		f.binary:                      fakeBinary,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"x/long", "x/short"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// command is the program under test in the package folder pkg, as go test starts it.
func (f shardFix) command(t *testing.T, pkg string, testFlags ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(testutil.Context(t), "/proc/self/exe", append([]string{"-table", f.table, "-extra", "2", "-slots", f.slots, f.binary}, testFlags...)...)
	cmd.Dir = filepath.Join(f.root, pkg)
	cmd.Env = append(os.Environ(), roleVar+"=1")
	return cmd
}

func output(t *testing.T, cmd *exec.Cmd) (string, int) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// Every test runs in exactly one part, with the flags go test gave, and each part's output is whole. The tests a call chooses by name are
// split the same way.
func TestEveryTestRunsInOnePart(t *testing.T) {
	f := newShardFix(t)
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{[]string{"-test.timeout=30m0s", "-test.v=test2json"}, "ExampleF FuzzE TestA TestB TestBad TestC TestG TestH TestI TestJ"},
		{[]string{"-test.run=^(TestA|TestB|TestC|TestG|TestH|TestI|TestJ|TestNone)$", "-test.skip=^(TestB|TestNone)$"}, "TestA TestC TestG TestH TestI TestJ"},
	} {
		out, code := output(t, f.command(t, "x/long", tc.flags...))
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 3*3+1 || !strings.HasPrefix(lines[9], "testshard: 3 parts: ") {
			t.Fatalf("want three parts of three lines and the summary:\n%s", out)
		}
		var ran []string
		for i := 0; i < 9; i += 3 {
			names, ok := strings.CutPrefix(lines[i], "begin "+strings.Join(tc.flags, " ")+" -test.run=^(")
			if !ok || lines[i+1] != "to standard error" || lines[i+2] != "end" {
				t.Fatalf("part %d is not whole:\n%s", i/3, out)
			}
			ran = append(ran, strings.Split(strings.TrimSuffix(names, ")$"), "|")...)
		}
		slices.Sort(ran)
		if strings.Join(ran, " ") != tc.want {
			t.Errorf("%v: ran %v, want %s", tc.flags, ran, tc.want)
		}
	}
}

// A package the table does not name, and a call that chose subtests, measures or writes a file, run as without the program; so do few tests.
func TestWhatIsNotSplit(t *testing.T) {
	f := newShardFix(t)
	for _, tc := range []struct{ pkg, flag string }{
		{"x/short", "-test.timeout=1m"}, {"x/long", "-test.run=^TestA$"}, {"x/long", "-test.run=Test/sub"}, {"x/long", "-test.skip=TestA/sub"},
		{"x/long", "-test.run=("}, {"x/long", "-test.bench=."}, {"x/long", "-test.coverprofile=c.out"}, {"x/long", "-test.testlogfile=log"},
	} {
		out, code := output(t, f.command(t, tc.pkg, tc.flag))
		if want := "begin " + tc.flag + "\nto standard error\nend\n"; code != 0 || out != want {
			t.Errorf("%s %s: exit %d, %q, want %q", tc.pkg, tc.flag, code, out, want)
		}
	}
}

// -tmp is the test binary's temporary folder, split or not, and not a word of its arguments.
func TestTheTestsTemporaryFolder(t *testing.T) {
	f := newShardFix(t)
	says := "#!/bin/sh\nif [ \"$1\" = -test.list=. ]; then printf 'TestA\\nTestB\\nTestC\\nTestD\\nTestE\\nTestF\\n'; exit 0; fi\necho \"in $TMPDIR and $GOTMPDIR\"\n"
	if err := os.WriteFile(f.binary, []byte(says), 0o755); err != nil {
		t.Fatal(err)
	}
	for pkg, parts := range map[string]int{"x/short": 1, "x/long": 3} {
		cmd := f.command(t, pkg)
		cmd.Args = slices.Insert(cmd.Args, 1, "-tmp", "/a/folder")
		if out, code := output(t, cmd); code != 0 || strings.Count(out, "in /a/folder and /a/folder\n") != parts {
			t.Errorf("%s: exit %d, want %d parts with the folder:\n%s", pkg, code, parts, out)
		}
		cmd = f.command(t, pkg)
		cmd.Args = slices.Insert(cmd.Args, 1, "-tmp", "a/folder")
		if out, code := output(t, cmd); code != 2 || !strings.Contains(out, "must be absolute") {
			t.Errorf("%s: a relative folder: exit %d %q", pkg, code, out)
		}
	}
}

// A failed part fails the run with its status, and the other parts' output is still there.
func TestAFailedPartFailsTheRun(t *testing.T) {
	f := newShardFix(t)
	if err := os.WriteFile(filepath.Join(f.root, "bin", "bad"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := output(t, f.command(t, "x/long"))
	if code != 3 || strings.Count(out, "begin ") != 3 || strings.Count(out, "\nend\n") != 2 || !strings.Contains(out, "--- FAIL: TestBad\n") {
		t.Errorf("exit %d, want 3 with three parts, two of them ended:\n%s", code, out)
	}
}

// A signal go test sends this program reaches every part that runs, and their output is printed.
func TestASignalReachesEveryPart(t *testing.T) {
	f := newShardFix(t)
	waits := `#!/bin/sh
if [ "$1" = -test.list=. ]; then printf 'TestA\nTestB\nTestC\nTestD\nTestE\nTestF\n'; exit 0; fi
trap 'echo told; exit 7' TERM
: > "${0%/*}/there.$$"
while :; do sleep 0.05; done
`
	if err := os.WriteFile(f.binary, []byte(waits), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := f.command(t, "x/long")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, func() bool {
		there, _ := filepath.Glob(filepath.Join(f.root, "bin", "there.*"))
		return len(there) == 3
	}, "three parts did not start")
	if err := cmd.Process.Signal(unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code != 7 || strings.Count(out.String(), "told\n") != 3 {
		t.Errorf("exit %d, want 7 and three parts told:\n%s", code, out.String())
	}
}

// The places beside the first parts are counted over every process that uses the folder, and come back.
func TestPlacesAreShared(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "slots")
	one, other := &places{dir: dir, n: 2}, &places{dir: dir, n: 2}
	a, b := one.take(), other.take()
	if a == nil || b == nil || one.take() != nil || other.take() != nil {
		t.Fatal("two places were not given out exactly once")
	}
	a()
	if c := other.take(); c == nil {
		t.Error("a place that came back is not given out")
	} else {
		c()
	}
	b()
}

func TestTheTableIsHeldToItsForm(t *testing.T) {
	f := newShardFix(t)
	for _, row := range []string{"x/long 3", "x/long # 900 s", "x/long 1 # 900 s", "x/long three # 900 s", "x/long 3 4 # 900 s"} {
		if err := os.WriteFile(f.table, []byte("# comment\n"+row+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, code := output(t, f.command(t, "x/short")); code != 2 || !strings.Contains(out, "shards.txt:2: ") {
			t.Errorf("%q: exit %d %q, want 2 and the line", row, code, out)
		}
	}
}

// The repository's own table names packages that exist.
func TestTheRepositorysTableNamesPackages(t *testing.T) {
	text, err := os.ReadFile("../../test/shards.txt")
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for line := range strings.Lines(string(text)) {
		pkg, _, _ := strings.Cut(line, " ")
		if pkg = strings.TrimSpace(pkg); pkg == "" || pkg == "#" {
			continue
		}
		rows++
		if tests, _ := filepath.Glob(filepath.Join("../..", pkg, "*_test.go")); len(tests) == 0 {
			t.Errorf("%s has no tests", pkg)
		}
	}
	if rows == 0 {
		t.Error("the table names no package")
	}
	t.Chdir("../../internal/cli")
	if n, err := partsOf("../../test/shards.txt"); err != nil || n < 2 {
		t.Errorf("internal/cli: %d parts, %v", n, err)
	}
}

// go test reads the parts as one package: every test has one result, a skipped and a failed one included, and the
// package fails.
func TestGoTestReadsThePartsAsOnePackage(t *testing.T) {
	f := newShardFix(t)
	src := "package long\n\nimport \"testing\"\n\n"
	for i := range 9 {
		body := `t.Run("sub", func(t *testing.T) { t.Log("said") })`
		switch i {
		case 4:
			body = `t.Skip("not here")`
		case 7:
			body = `t.Error("wrong")`
		}
		src += fmt.Sprintf("func TestN%d(t *testing.T) { %s }\n", i, body)
	}
	for path, text := range map[string]string{"go.mod": "module example.test/m\n\ngo 1.24\n", "x/long/long_test.go": src} {
		if err := os.WriteFile(filepath.Join(f.root, path), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(testutil.Context(t), "go", "test", "-count=1", "-json", "-exec", self+" -table "+f.table+" -extra 2 -slots "+f.slots, "./x/long")
	cmd.Dir = f.root
	cmd.Env = append(os.Environ(), roleVar+"=1", "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local")
	out, err := cmd.Output()
	if err == nil {
		t.Fatalf("go test passed over a failed test:\n%s", out)
	}
	results, summary := map[string]string{}, 0
	for line := range bytes.Lines(out) {
		var e struct{ Action, Test, Output string }
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		if e.Action == "output" && strings.HasPrefix(e.Output, "testshard: 3 parts: ") {
			summary++
		}
		if e.Action == "pass" || e.Action == "fail" || e.Action == "skip" {
			if results[e.Test] != "" {
				t.Errorf("%q has two results", e.Test)
			}
			results[e.Test] = e.Action
		}
	}
	want := map[string]string{"": "fail"}
	for i := range 9 {
		name := fmt.Sprintf("TestN%d", i)
		want[name] = "pass"
		switch i {
		case 4:
			want[name] = "skip"
		case 7:
			want[name] = "fail"
		default:
			want[name+"/sub"] = "pass"
		}
	}
	if fmt.Sprint(results) != fmt.Sprint(want) || summary != 1 {
		t.Errorf("results %v, want %v; %d summary lines\n%s", results, want, summary, out)
	}
}
