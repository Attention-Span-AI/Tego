// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The closing lines name the .env files the built-in list refuses in the table the run enforces, so a program that
// stopped on one says more than "permission denied". The list holds only what this run does refuse: a file a write
// entry of the contract names is not in it, nor is any with the list turned off, nor one nothing enforces.
func TestRefusedEnvFilesAreTheOnesTheRunRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"the built-in list", "tier: landlock\n", []string{".env", ".env.local", "sub/.env"}},
		{"one file allowed by name", "tier: landlock\nfs:\n  write: [\"{dir}/.env\", \"/dev/null\"]\n", []string{".env.local", "sub/.env"}},
		{"the list turned off", "tier: landlock\nfs:\n  deny_read: []\n", nil},
		{"inside a write folder, reads held", "tier: landlock\nfs:\n  write: [\"{dir}/sub/\"]\n", []string{".env", ".env.local", "sub/.env"}},
		{"inside a write folder, reads direct", "tier: landlock\nfs:\n  write: [\"{dir}/sub/\"]\n  reads: direct\n", []string{".env", ".env.local"}},
		{"nothing enforced (--observe)", "tier: landlock\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := envProject(t)
			rt := compileEnvTable(t, dir, tc.body)
			if strings.HasPrefix(tc.name, "nothing enforced") {
				rt.Tier = backend.TierObserve
			}
			var got []string
			for _, p := range refusedEnvFiles(rt) {
				rel, err := filepath.Rel(dir, p)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, rel)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("refused .env files %q, want %q", got, tc.want)
			}
		})
	}
}

func compileEnvTable(t *testing.T, dir, body string) *agent.RuleTable {
	t.Helper()
	y := "version: 0\nname: e\ncommand: [\"/bin/true\"]\n" + strings.ReplaceAll(body, "{dir}", dir)
	c, _, err := agent.LoadBytes(filepath.Join(dir, "e.yaml"), []byte(y), nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	rt, _, err := agent.Compile(c, config.Builtin(), agent.WithCwd(dir), agent.WithHome(t.TempDir()), agent.Offline())
	if err != nil {
		t.Fatalf("compile %q: %v", body, err)
	}
	return rt
}

// envProject is a project folder with the .env files of the cases above and an example file beside them.
func envProject(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{".env", ".env.local", ".env.example", "sub/.env"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("A=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestEnvFileLines(t *testing.T) {
	const dir = "/home/u/proj"
	read := func(target, rule string) receiptspec.Refusal {
		return receiptspec.Refusal{Kind: string(record.KindFS), Target: target, Rule: rule, Reason: string(record.ReasonReadDenied)}
	}
	summary := func(exit int, files []string, refusals ...receiptspec.Refusal) *endSummary {
		rc := &receipt.Receipt{Cwd: dir}
		rc.Refusals.List = refusals
		return &endSummary{run: "r1", rc: rc, chain: "chain verified", agentFailed: exit, envFiles: files}
	}

	// Nothing recorded: the file in the project is named, and only as what may be the cause.
	got := summary(1, []string{dir + "/.env"}).envFileLines()
	for _, want := range []string{
		"  .env: the agent ended with exit status 1, and Tego refuses " + dir + "/.env from the start, which may be why",
		"move the file out of the project",
		"env.pass",
		`fs.write: ["` + dir + `/.env"]`,
		"read and change",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the lines lack %q:\n%s", want, got)
		}
	}
	// A refusal of the read was recorded: it is said as a fact, and only the files the record shows are named.
	for name, s := range map[string]*endSummary{
		"a file on the list": summary(1, []string{dir + "/.env", dir + "/sub/.env"}, read(dir+"/sub/.env", "fs.deny_read["+dir+"/sub/.env]")),
		"a file made during the run": summary(1, []string{dir + "/.env"},
			read(dir+"/sub/.env", "fs.deny_read["+dir+"/**/.env]")),
	} {
		got := s.envFileLines()
		if !strings.Contains(got, "the agent's read of "+dir+"/sub/.env was refused (Tego refuses .env files from the start), and it ended with exit status 1") {
			t.Errorf("%s: %q", name, got)
		}
		if strings.Contains(got, "may be why") || strings.Contains(got, dir+"/.env ") {
			t.Errorf("%s: a file the record does not show is named, or the fact is hedged: %q", name, got)
		}
	}
	// Several files: the folder's own first, three named, the rest counted.
	many := summary(2, []string{dir + "/a/.env", dir + "/b/.env", dir + "/c/.env", dir + "/.env"}).envFileLines()
	if !strings.Contains(many, "Tego refuses "+dir+"/.env, "+dir+"/a/.env, "+dir+"/b/.env and 1 more from the start") {
		t.Errorf("several files: %q", many)
	}
	// No line: the agent ended well, no file lies in its folder, or a declared rule of the person's own refused.
	for name, s := range map[string]*endSummary{
		"ended well":         summary(0, []string{dir + "/.env"}, read(dir+"/.env", "fs.deny_read["+dir+"/.env]")),
		"no such file":       summary(1, nil),
		"outside the folder": summary(1, []string{"/home/u/other/.env"}),
		"their own rule":     summary(1, nil, read(dir+"/.env", "fs.deny_read[./.env]")),
	} {
		if got := s.envFileLines(); got != "" {
			t.Errorf("%s: %q, want nothing", name, got)
		}
	}
	// Both closing forms carry it: the two lines of a pipe and the terminal footer take disclosures.
	if s := summary(1, []string{dir + "/.env"}); !strings.Contains(s.text(), "  .env: ") || !strings.Contains(s.disclosures(), "  .env: ") {
		t.Errorf("the closing lines lack the .env lines:\n%s", s.text())
	}
}
