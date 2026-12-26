// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestReleaseCarriesTheServersEnvironment: what the shim releases the stage with is the environment the stage execs the
// server with, byte for byte (a value that is not UTF-8 included), and the pinned program's identity; an empty
// environment releases nothing.
func TestReleaseCarriesTheServersEnvironment(t *testing.T) {
	env := []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8\xff", "EMPTY="}
	prog := Program{Path: "/usr/bin/python3.12", Dev: 1<<40 | 7, Ino: 1<<50 | 9, Script: true}
	var b bytes.Buffer
	if err := Release(&b, EncodeEnv(env), prog); err != nil {
		t.Fatal(err)
	}
	got, ident, err := readRelease(&b)
	prog.Path = ""
	if err != nil || !slices.Equal(got, env) || ident != prog {
		t.Fatalf("released %q %+v, %v; want %q %+v", got, ident, err, env, prog)
	}
	if err := Release(&b, nil, prog); !errors.Is(err, ErrNoServerEnv) {
		t.Fatalf("an empty environment released: %v", err)
	}
	for name, msg := range map[string][]byte{"end of input": nil, "no release byte": {0, 0, 0, 0, 1, 'x'}, "no length": {1, 0, 0, 0, 0},
		"no identity": {1, 0, 0, 0, 2, 'x', 0}} {
		if env, _, err := readRelease(bytes.NewReader(msg)); err == nil {
			t.Errorf("%s: released with %q", name, env)
		}
	}
}

// pinFile writes an executable file at path with body and pins it as the launcher does.
func pinFile(t *testing.T, path, body string) Program {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	prog, fd, err := PinProgram(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	return prog
}

// TestPinProgramHoldsTheFileWhereItLies: the pin is the file a link leads to, by its resolved path and identity, and
// says whether it starts with #!; the check runs on the resolved path, and a refusal of it, a missing file, a folder or
// a file that is not executable pins nothing.
func TestPinProgramHoldsTheFileWhereItLies(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	prog := pinFile(t, target, "#!/bin/sh\n")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	var checked string
	viaLink, fd, err := PinProgram(link, func(resolved string) error { checked = resolved; return nil })
	if err != nil {
		t.Fatal(err)
	}
	_ = fd.Close()
	if viaLink != prog || prog.Path != target || !prog.Script || checked != target {
		t.Fatalf("pinned %+v through the link, %+v by its name, checked %q; want %s, a script", viaLink, prog, checked, target)
	}
	if bin := pinFile(t, filepath.Join(dir, "bin"), "\x7fELF"); bin.Script {
		t.Fatalf("a file without #! pinned as a script: %+v", bin)
	}
	if err := os.WriteFile(filepath.Join(dir, "data"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("in a write entry")
	for name, tc := range map[string]struct {
		path  string
		check func(string) error
	}{
		"the check refuses": {link, func(string) error { return refused }},
		"missing":           {filepath.Join(dir, "missing"), nil},
		"a folder":          {dir, nil},
		"not executable":    {filepath.Join(dir, "data"), nil},
	} {
		if prog, fd, err := PinProgram(tc.path, tc.check); err == nil || fd != nil {
			t.Errorf("%s: pinned %+v", name, prog)
		}
	}
}

// TestStageRunsOnlyThePinnedFile: the stage runs the file pinned when the run started and no other (ADR 0126,
// amendment 2026-12-22 (8)). A binary is run through the stage's own descriptor of that file, so no name is looked up
// after the check; a #! script by its resolved path. A file put at that path since, or a link put there to the same
// file, is refused before anything runs. Each start is a real one, in a child of this test binary (execPinnedMain).
func TestStageRunsOnlyThePinnedFile(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := func(prog Program, argv ...string) string {
		t.Helper()
		b, err := json.Marshal(prog)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], append([]string{string(b)}, argv...)...)
		cmd.Env = append(os.Environ(), envFakeShim+"=exec-pinned")
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(fmt.Sprintf("%s %v", out, err))
	}
	// The kernel names the process by the last part of the path it was executed by: a descriptor's number.
	sh, fd, err := PinProgram("/bin/sh", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	got := start(sh, "sh", "-c", `read -r name </proc/$$/comm; echo "name=$name env=$PINNED"`)
	if !regexp.MustCompile(`^name=[0-9]+ env=yes\s+<nil>$`).MatchString(got) {
		t.Errorf("the binary's start said %q, want it run by a descriptor's number with the given environment", got)
	}
	script := pinFile(t, filepath.Join(dir, "script"), "#!/bin/sh\necho \"ran $0\"\n")
	if got := start(script, "script"); got != "ran "+script.Path+"\n <nil>" {
		t.Errorf("the script's start said %q, want it run by its path %s", got, script.Path)
	}

	bin := pinFile(t, filepath.Join(dir, "bin"), "\x7fELF")
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("#!/bin/sh\necho other\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, bin.Path); err != nil {
		t.Fatal(err)
	}
	const refused = "is not the file the run found for the server when it started"
	if got := start(bin, "bin"); !strings.Contains(got, refused) {
		t.Errorf("a file put at the pinned path: %q, want the start refused", got)
	}
	moved := filepath.Join(dir, "moved")
	if err := os.Rename(script.Path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, script.Path); err != nil {
		t.Fatal(err)
	}
	if got := start(script, "script"); !strings.Contains(got, refused) {
		t.Errorf("a link to the pinned file put at its path: %q, want the start refused", got)
	}
}

// execPinnedMain is TestStageRunsOnlyThePinnedFile's child: it becomes the pinned program args[0] holds (JSON) with the
// rest of args as its argv, or prints why not.
func execPinnedMain(args []string) int {
	var prog Program
	if err := json.Unmarshal([]byte(args[0]), &prog); err != nil {
		fmt.Println(err)
		return 2
	}
	fmt.Println(execProgram(prog, args[1:], []string{"PINNED=yes", "PATH=/usr/bin:/bin"}))
	return 1
}

// TestHelloOKCarriesTheRunsEnvironment: the ok to a shim's hello carries the start environment and the start folder
// the run gave the service, and the program it pinned when it was made; a service the run gave no environment or
// folder refuses the shim (ADR 0126, amendment 2026-12-21 (4) and (6), amendment 2026-12-22 (8)).
func TestHelloOKCarriesTheRunsEnvironment(t *testing.T) {
	s, _, _ := start(t, nil, filesServer())
	want, err := filepath.EvalSymlinks(testProgram)
	if err != nil {
		t.Fatal(err)
	}
	_, f := dial(t, s, "files", filesCmd)
	if !f.OK || !bytes.Equal(f.Env, EncodeEnv(testServerEnv)) || f.Dir != testServerDir || f.Program == nil || f.Program.Path != want ||
		f.Program.Name != testProgram {
		t.Fatalf("answer %+v (program %+v), want ok with %q in %s and the program %s named %s", f, f.Program, testServerEnv, testServerDir, want, testProgram)
	}
	for _, tc := range []struct {
		name, dir, refusal string
		env                []string
	}{
		{"no environment", testServerDir, "no start environment", nil},
		{"no folder", "", "no start folder", testServerEnv},
		{"a relative folder", "project", "no start folder", testServerEnv},
	} {
		none, _, _ := start(t, nil, filesServer())
		none.UseServerStart(tc.env, tc.dir)
		if _, f := dial(t, none, "files", filesCmd); f.OK || len(f.Env) != 0 || f.Dir != "" || !strings.Contains(f.Error, tc.refusal) {
			t.Fatalf("%s: the service answered %+v", tc.name, f)
		}
	}
}

// TestAServerStartsUnderANameThatIsAPath: a command's first word that is a path stays the server's argv[0] as the
// contract wrote it, and a bare one becomes the path compile found it at, its links not followed, so an interpreter
// that finds its modules from its argv[0] makes no PATH search for it.
func TestAServerStartsUnderANameThatIsAPath(t *testing.T) {
	const found = "/home/a/project/.venv/bin/python3"
	for word, want := range map[string]string{
		"python3":             found,
		"./.venv/bin/python3": "./.venv/bin/python3",
		found:                 found,
	} {
		if got := serverName(Server{Command: []string{word, "server.py"}, Program: found}); got != want {
			t.Errorf("a server whose command starts with %s starts as %s, want %s", word, got, want)
		}
	}
}

// TestNewPinsEachStdioServersProgram: the service is made when the run starts, and it pins every stdio server's
// program then, after compile's check of it holds again where the file lies; a server compile found no program for, or
// whose file the check refuses, refuses the service, and so the run. A url server has no program.
func TestNewPinsEachStdioServersProgram(t *testing.T) {
	want, err := filepath.EvalSymlinks(testProgram)
	if err != nil {
		t.Fatal(err)
	}
	var checked []string
	s, err := New(Options{Servers: []Server{filesServer(), {Name: "web", URL: "http://127.0.0.1:1/mcp"}}, Exe: "/usr/bin/tego",
		CheckProgram: func(server, resolved string) error { checked = append(checked, server+" "+resolved); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Stop()
	if !slices.Equal(checked, []string{"files " + want}) {
		t.Fatalf("checked %q, want files at %s only", checked, want)
	}
	refused := errors.New("lies in fs.write")
	noProgram := filesServer()
	noProgram.Program = ""
	for name, tc := range map[string]struct {
		server Server
		check  func(string, string) error
		said   string
	}{
		"no program":         {noProgram, nil, "compile found no program"},
		"the check refuses":  {filesServer(), func(string, string) error { return refused }, refused.Error()},
		"not there any more": {Server{Name: "files", Command: filesCmd, Program: filepath.Join(t.TempDir(), "gone")}, nil, "no such file"},
	} {
		if s, err := New(Options{Servers: []Server{tc.server}, Exe: "/usr/bin/tego", CheckProgram: tc.check}); err == nil || !strings.Contains(err.Error(), tc.said) {
			if s != nil {
				_ = s.Stop()
			}
			t.Errorf("%s: made the service (%v), want an error saying %q", name, err, tc.said)
		}
	}
}
