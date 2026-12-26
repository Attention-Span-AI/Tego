// SPDX-License-Identifier: AGPL-3.0-only

package devnames

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/receipt"
)

// has returns an exists function that answers true for the files named.
func has(files ...string) func(string) bool {
	return func(f string) bool {
		for _, n := range files {
			if f == n {
				return true
			}
		}
		return false
	}
}

func TestShellLinesNameTheFilesTheRunChangedOneLinePerFolder(t *testing.T) {
	f := receipt.Files{Recorded: true,
		Written: []string{"/home/u/proj/flake.nix", "/home/u/proj/main.go", "/home/u/flake.lock"},
		Deleted: []string{"/home/u/proj/.envrc"},
		Created: []string{"/home/u/proj/nix/hello.nix", "/home/u/proj/nix/sources.json", "/home/u/proj/docs/a.json", "/elsewhere/tool.nix"},
		Renamed: []receipt.Rename{{From: "/tmp/x", To: "/home/u/proj/shell.nix"}},
	}
	got := ShellLines(ShellInput{Cwd: "/home/u/proj/sub", Files: f, Exists: has("/home/u/proj/flake.nix")})
	want := []string{
		"this run changed flake.lock in /home/u. Your next `nix develop` or `nix-shell` there runs what they say, as you and outside Tego, and chooses which programs the next run's names lead to. Read them first: `git -C /home/u diff HEAD -- flake.lock` shows what is not committed, `git -C /home/u log -p -- flake.lock` a commit this run made.",
		"this run changed .envrc, flake.nix, nix/hello.nix, nix/sources.json, shell.nix in /home/u/proj. Your next `nix develop` or `nix-shell` there runs what they say, as you and outside Tego, and chooses which programs the next run's names lead to. Read them first: `git -C /home/u/proj diff HEAD -- .envrc flake.nix nix/hello.nix nix/sources.json shell.nix` shows what is not committed, `git -C /home/u/proj log -p -- .envrc flake.nix nix/hello.nix nix/sources.json shell.nix` a commit this run made.",
		"with direnv in /home/u/proj, your next prompt may already have run them.",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ShellLines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestShellLinesSayChangedForARemovalAndNothingForOtherFiles: a deleted or renamed shell file is a change, a *.nix file outside any
// shell folder and a file of another kind are not, and a run that changed none says nothing when its record answers.
func TestShellLinesSayChangedForARemovalAndNothingForOtherFiles(t *testing.T) {
	got := ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true, Deleted: []string{"/p/flake.lock"}}, Exists: has()})
	if len(got) != 1 || !strings.HasPrefix(got[0], "this run changed flake.lock in /p.") || strings.Contains(strings.ToLower(got[0]), "wrote") {
		t.Errorf("a removal: %q", got)
	}
	for name, f := range map[string]receipt.Files{
		"no file":                        {Recorded: true},
		"a source file":                  {Recorded: true, Written: []string{"/p/main.go", "/p/docs/shell.txt"}},
		"a .nix file in no shell folder": {Recorded: true, Written: []string{"/elsewhere/x.nix", "/p/x.nix"}},
		"a sources.json elsewhere":       {Recorded: true, Written: []string{"/p/data/sources.json"}},
	} {
		if got := ShellLines(ShellInput{Cwd: "/p", Files: f, Exists: has()}); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A .nix file under a shell folder that an .envrc makes one, found by looking at the disk.
	got = ShellLines(ShellInput{Cwd: "/p/sub", Files: receipt.Files{Recorded: true, Written: []string{"/p/lib/x.nix"}}, Exists: has("/p/.envrc", "/p/.git")})
	if len(got) != 2 || !strings.Contains(got[0], "changed lib/x.nix in /p.") || !strings.HasPrefix(got[1], "with direnv in /p,") {
		t.Errorf("a .nix file under the folder of an .envrc: %q", got)
	}
	// A name with a space is one shell word in the command the line prints.
	got = ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true, Written: []string{"/p/my dir/flake.nix"}}, Exists: has()})
	if len(got) != 1 || !strings.Contains(got[0], "`git -C '/p/my dir' diff HEAD -- flake.nix`") {
		t.Errorf("a file in a folder with a space: %q", got)
	}
	got = ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true, Written: []string{"/p/nix/we ird.nix", "/p/flake.nix"}}, Exists: has()})
	if len(got) != 1 || !strings.Contains(got[0], "'nix/we ird.nix'") {
		t.Errorf("a file with a space: %q", got)
	}
}

// TestShellLinesSayTheyCannotSayWhenTheRecordCannotAnswer: when a run's contract could write a dev shell's files and its record
// does not say what it changed (the allowed writes were not recorded, the list was cut, the caller says why), the line says it
// cannot say, in words that never read as "nothing changed". A contract that could not write them gets nothing; a caller that
// does not know takes a shell folder at or above the working folder as the sign.
func TestShellLinesSayTheyCannotSayWhenTheRecordCannotAnswer(t *testing.T) {
	const sure = "cannot say whether this run changed them"
	unrecorded := receipt.Files{Recorded: false}
	got := ShellLines(ShellInput{Cwd: "/p", Files: unrecorded, MayWrite: MayWriteYes, Exists: has()})
	if len(got) != 1 || !strings.Contains(got[0], sure) || !strings.Contains(got[0], "(its record does not hold the writes a run is allowed)") ||
		!strings.HasPrefix(got[0], "this run could write the files your dev shell is made from, and its record") {
		t.Errorf("not recorded: %q", got)
	}
	if got := ShellLines(ShellInput{Cwd: "/p", Files: unrecorded, MayWrite: MayWriteNo, Exists: has()}); len(got) != 0 {
		t.Errorf("a contract that cannot write them: %q", got)
	}
	got = ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true, Truncated: true}, MayWrite: MayWriteYes, Exists: has()})
	if len(got) != 1 || !strings.Contains(got[0], sure) || !strings.Contains(got[0], "stops at 1000 paths") {
		t.Errorf("a list cut: %q", got)
	}
	got = ShellLines(ShellInput{Cwd: "/p", Why: "the run's record was off", MayWrite: MayWriteYes, Exists: has()})
	if len(got) != 1 || !strings.Contains(got[0], "(the run's record was off)") {
		t.Errorf("a caller's reason: %q", got)
	}
	// Unknown: the dashboard reads a record, not a compile.
	if got := ShellLines(ShellInput{Cwd: "/p", Files: unrecorded, Exists: has()}); len(got) != 0 {
		t.Errorf("no shell file at or above the working folder: %q", got)
	}
	got = ShellLines(ShellInput{Cwd: "/p/sub", Files: unrecorded, Exists: has("/p/flake.nix", "/p/.git")})
	if len(got) != 1 || !strings.HasPrefix(got[0], "this project holds the files a dev shell is made from, and the record of this run cannot say whether this run changed them (") {
		t.Errorf("a shell file above the working folder: %q", got)
	}
	// A cut list that still names a change says the change and that there may be more.
	got = ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true, Truncated: true, Written: []string{"/p/flake.nix"}}, Exists: has()})
	if len(got) != 2 || !strings.HasPrefix(got[1], "the list of files this run changed stops at 1000 paths") {
		t.Errorf("a cut list with a change: %q", got)
	}
	for _, l := range got {
		for _, bad := range []string{"approved", "accepted", "protected", "pinned", "detected", "unchanged", "same", "sandbox", "safe"} {
			if strings.Contains(strings.ToLower(l), bad) {
				t.Errorf("the words say %q: %s", bad, l)
			}
		}
	}
}

// TestLostWhySaysWhenTheRecordLostOrMayHaveLostEvents: a receipt whose record lost some events, or cannot say whether it did,
// is a record that cannot answer; a tier's declared blind spot and the gaps of other fields are not.
func TestLostWhySaysWhenTheRecordLostOrMayHaveLostEvents(t *testing.T) {
	gap := func(field, code, class string) receipt.CoverageGap {
		return receipt.CoverageGap{Field: field, Code: code, Class: class}
	}
	if got := LostWhy([]receipt.CoverageGap{gap("tokens", receipt.CodeUnpriced, "")}); got != "" {
		t.Errorf("a gap of another field: %q", got)
	}
	if got := LostWhy([]receipt.CoverageGap{gap("record", receipt.CodeMissedActions, receipt.ClassDeclaredTierLimit)}); got != "" {
		t.Errorf("a tier's declared limit: %q", got)
	}
	for _, g := range []receipt.CoverageGap{gap("record", receipt.CodeMissedActions, ""), gap("record", receipt.CodeRecordUncertain, "")} {
		if got := LostWhy([]receipt.CoverageGap{g}); got != "its record lost, or may have lost, some events" {
			t.Errorf("%s: %q", g.Code, got)
		}
	}
}

// TestShellLinesSayTheyCannotSayWhenTheRecordLostEvents: a record that lost events (the caller's Why) and holds no change
// to a shell file gives the cannot-say line, and one that holds a change gives it and says there may be more.
func TestShellLinesSayTheyCannotSayWhenTheRecordLostEvents(t *testing.T) {
	why := LostWhy([]receipt.CoverageGap{{Field: "record", Code: receipt.CodeMissedActions}})
	got := ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true}, Why: why, MayWrite: MayWriteYes, Exists: has()})
	if len(got) != 1 || !strings.Contains(got[0], "cannot say whether this run changed them (its record lost, or may have lost, some events)") {
		t.Errorf("a lost window and no change: %q", got)
	}
	got = ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true, Written: []string{"/p/flake.nix"}}, Why: why, MayWrite: MayWriteYes, Exists: has()})
	if len(got) != 2 || !strings.HasPrefix(got[0], "this run changed flake.nix in /p.") || got[1] != "its record lost, or may have lost, some events, so there may be more." {
		t.Errorf("a lost window and a change: %q", got)
	}
}

// printedCommands are the commands between backticks in a line that start with git.
func printedCommands(line string) []string {
	var out []string
	for _, m := range regexp.MustCompile("`(git [^`]*)`").FindAllStringSubmatch(line, -1) {
		out = append(out, m[1])
	}
	return out
}

// TestShellLinesCommandsNameTheFolderAndShowTheChangeFromAnyFolder: the commands the line prints read the folder the file is in,
// quoted like the names, so run from another folder (and from a folder that holds a file of the same name) they show the change
// before it is committed, after a `git add`, and after a commit.
func TestShellLinesCommandsNameTheFolderAndShowTheChangeFromAnyFolder(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "my repo", "sub")
	elsewhere := filepath.Join(root, "other")
	for _, d := range []string{repo, elsewhere} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A file of the same name in the folder the person stands in, which a command without the folder would read instead.
	if err := os.WriteFile(filepath.Join(elsewhere, "flake.nix"), []byte("{ other = 1; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "HOME="+root, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid", "GIT_PAGER=cat", "PAGER=cat")
	sh := func(dir, script string) string {
		cmd := exec.Command("sh", "-c", script)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return string(out)
	}
	sh(repo, "git init -q . && printf 'old\\n' > flake.nix && git add flake.nix && git commit -q -m first")
	lines := ShellLines(ShellInput{Cwd: repo, Files: receipt.Files{Recorded: true, Written: []string{filepath.Join(repo, "flake.nix")}}, Exists: has()})
	if len(lines) != 1 {
		t.Fatalf("lines: %q", lines)
	}
	cmds := printedCommands(lines[0])
	if len(cmds) != 2 || !strings.HasPrefix(cmds[0], "git -C '"+repo+"' diff HEAD -- ") || !strings.HasPrefix(cmds[1], "git -C '"+repo+"' log -p -- ") {
		t.Fatalf("the commands: %q (line %q)", cmds, lines[0])
	}
	sh(repo, "printf 'new\\n' > flake.nix")
	if got := sh(elsewhere, cmds[0]); !strings.Contains(got, "+new") || strings.Contains(got, "other") {
		t.Errorf("after the change, from another folder:\n%s", got)
	}
	sh(repo, "git add flake.nix")
	if got := sh(elsewhere, cmds[0]); !strings.Contains(got, "+new") {
		t.Errorf("after git add:\n%s", got)
	}
	sh(repo, "git commit -q -m second")
	if got := sh(elsewhere, cmds[1]); !strings.Contains(got, "+new") || !strings.Contains(got, "second") {
		t.Errorf("after a commit:\n%s", got)
	}
}

// TestShellLinesWriteUnusualCharactersAsEscapesNotAsAnotherName: a control or bidi character in a folder or file name is written
// as an escape, in the line the terminal and the page share, so the sentence never names a different folder (the character
// dropped) and a reordering character never reaches the page as it is.
func TestShellLinesWriteUnusualCharactersAsEscapesNotAsAnotherName(t *testing.T) {
	got := ShellLines(ShellInput{Cwd: "/home/u/pro\x01j", Files: receipt.Files{Recorded: true, Written: []string{"/home/u/pro\x01j/flake.nix", "/home/u/pro\x01j/nix/a\u202eb.nix"}}, Exists: has("/home/u/pro\x01j/flake.nix")})
	if len(got) != 1 {
		t.Fatalf("lines: %q", got)
	}
	for _, want := range []string{"in /home/u/pro\\x01j.", "nix/a\\u202eb.nix", "git -C '/home/u/pro\\x01j' diff HEAD"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("missing %q in %q", want, got[0])
		}
	}
	for _, r := range got[0] {
		if r < ' ' || r == 0x7f || r == '\u202e' {
			t.Errorf("a raw %U in %q", r, got[0])
		}
	}
	why := ShellLines(ShellInput{Cwd: "/p", Why: "its record\x1b[2J", MayWrite: MayWriteYes, Exists: has()})
	if len(why) != 1 || strings.ContainsRune(why[0], 0x1b) {
		t.Errorf("a reason with a control character: %q", why)
	}
}

// TestShellLinesLookAtTheDiskOnlyWhenAFileOfTheShellChanged: a run whose record answers and whose changed files are none of a dev
// shell's (the common case, on any system) costs no look at the disk; the folders above the working folder are looked at only
// for a changed *.nix or sources.json file, which they decide the folder of.
func TestShellLinesLookAtTheDiskOnlyWhenAFileOfTheShellChanged(t *testing.T) {
	probes := 0
	exists := func(string) bool { probes++; return false }
	got := ShellLines(ShellInput{Cwd: "/home/u/proj/sub", Files: receipt.Files{Recorded: true, Written: []string{"/home/u/proj/sub/main.go", "/home/u/proj/README.md"}, Created: []string{"/tmp/x"}}, Exists: exists})
	if len(got) != 0 || probes != 0 {
		t.Errorf("a run that changed no shell file: %q, %d looks at the disk", got, probes)
	}
	got = ShellLines(ShellInput{Cwd: "/home/u/proj/sub", Files: receipt.Files{Recorded: true, Written: []string{"/home/u/proj/lib/x.nix"}}, Exists: exists})
	if len(got) != 0 || probes == 0 {
		t.Errorf("a changed *.nix file with no shell folder: %q, %d looks at the disk", got, probes)
	}
}

// TestShellLinesListAPathRecordedInTwoSpellingsOnce: a path the receipt holds as /p/./flake.nix and as /p/flake.nix is one file.
func TestShellLinesListAPathRecordedInTwoSpellingsOnce(t *testing.T) {
	got := ShellLines(ShellInput{Cwd: "/p", Files: receipt.Files{Recorded: true, Written: []string{"/p/./flake.nix", "/p/flake.nix"}, Created: []string{"/p//flake.nix"}}, Exists: has()})
	if len(got) != 1 || !strings.HasPrefix(got[0], "this run changed flake.nix in /p.") {
		t.Errorf("one file in three spellings: %q", got)
	}
}
