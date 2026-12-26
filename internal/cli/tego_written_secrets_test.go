// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/testutil/contracttest"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// tegoSecret is a file Tego itself writes (not the person, not the agent) with a credential in it: where it lives under
// the home, what it holds, and what keeps a run from reading it.
type tegoSecret struct {
	rel, holds, protect string
}

const (
	rowProtect  = "a built-in deny_read row (docs/spec/builtin-deny-read.md)"
	tegoProtect = "~/.tego, which every run read-denies (R6a)"
)

// tegoSecrets is every secret-bearing file Tego writes under the home: each must be refused to a run at every
// enforcing tier, whether it exists when the contract compiles or not.
var tegoSecrets = []tegoSecret{
	{agentEnvRel, "every sign-in `tego start` saved (CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_API_KEY, CODEX_API_KEY)", rowProtect},
	{".tego/dashboard.log", "the dashboard's log: its sign-in link, token included", tegoProtect},
	{".tego/sign-in-capture.log", "what the agent's own sign-in printed (claude setup-token's token); made and unlinked at once", tegoProtect},
	{signInSecret, "the login an agent's own sign-in saved (codex login), until Tego has moved it to the kept folder", tegoProtect},
}

// signInSecret is that file, in the folder of one sign-in.
const signInSecret = ".tego/" + signInFolders + "1/auth.json"

// The logins that Tego keeps for an agent, and the agent renews, are in the same list: a new one in agentknow's table
// fails here until a row refuses it to every other agent.
func init() {
	for _, a := range agentknow.Agents {
		for i := range a.KeptLogins {
			rel := keptRel(&a.KeptLogins[i])
			tegoSecrets = append(tegoSecrets, tegoSecret{rel, a.Display + "'s own login, kept by tego setup", rowProtect})
			writtenElsewhere[rel] = true
		}
	}
}

// writtenElsewhere names the entries of tegoSecrets that a package outside this test's scan writes: they are held to
// the read-deny check, and no classified function here has to write them. Another test file of the package adds them.
var writtenElsewhere = map[string]bool{}

// tegoModeSites classifies every function, in the packages that write Tego's own files, that makes a file private
// (mode 0600 or 0400, or os.CreateTemp, which makes 0600): "file.go:Func" to the entry of tegoSecrets it writes, or to
// "-" and the reason it holds no credential. A new such function fails TestTegoWrittenSecrets until it is classified
// here, so a file Tego writes with a secret in it cannot be added without being held to the read-deny list.
var tegoModeSites = map[string][2]string{
	"internal/cli/adopt.go:writeAdoptContract":               {"-", "a generated contract (rules text) in a private temporary folder"},
	"internal/cli/created.go:saveCreated":                    {"-", "the list of what Tego made: paths and digests"},
	"internal/cli/dashboard.go:restartDashboard":             {".tego/dashboard.log", ""},
	"internal/cli/heldnote.go:heldNoteShown":                 {"-", "a marker that a notice was shown"},
	"internal/cli/init.go:createTemp":                        {"-", "a rules file's temporary copy (tego init's agent.yaml, tego rules edit's save), rules text, before it is published"},
	"internal/cli/learn.go:writeProposal":                    {"-", "a proposal of rules, at the path the person gave"},
	"internal/cli/ownlog.go:openFileLocked":                  {"-", "~/.tego/tego.log, Tego's own log: paths and messages, never a token"},
	"internal/cli/receipt.go:runReceiptBundleCheck":          {"-", "a temporary copy of a receipt, which is public by design"},
	"internal/cli/retain.go:openRetentionStamp":              {"-", "a timestamp file in the ledger root"},
	"internal/cli/rules_edit.go:cmdRulesEdit":                {"-", "the rejected edit of a rules file (rules text), beside it"},
	"internal/cli/rules_edit.go:create":                      {"-", "a temporary copy of a rules file (rules text)"},
	"internal/cli/rules_replace.go:replaceUnrecorded":        {"-", "a registry contract and the text it replaced (rules text)"},
	"internal/cli/runsroom.go:runsRoom":                      {"-", "a count of bytes and runs in the ledger root"},
	"internal/cli/runstatus.go:Write":                        {"-", "the run's status document, at the path the person gave"},
	"internal/cli/setup_guide_maccopy.go:copyFromMac":        {"-", "the word choose or replace for the Mac's tego command, and an empty stop file"},
	"internal/cli/setup_guide_process.go:guideSetupToken":    {".tego/sign-in-capture.log", ""},
	"internal/cli/setup_guide_kept.go:makeKeptFolder":        {"-", "an agent's settings file; the login beside it is a row of the built-in list (keptLoginRows)"},
	"internal/cli/setup_guide_kept.go:keepInFile":            {"-", "the same settings file"},
	"internal/cli/setup_guide_kept.go:openSignIn":            {signInSecret, ""},
	"internal/cli/setup_guide_install.go:logged":             {"-", "~/.tego/setup-install.log: an agent installer's output"},
	"internal/cli/setup_guide_dashboard.go:openDashboardLog": {".tego/dashboard.log", ""},
	"internal/cli/setup_guide_files.go:replaceGuideSecret":   {agentEnvRel, ""},
	"internal/cli/setup_guide_project.go:rememberProject":    {"-", "the path of the last project"},
	"internal/cli/watch.go:writeGenericContract":             {"-", "a generated contract (rules text) in a private temporary folder"},
	"internal/control/agents/memory.go:discoveryStat":        {"-", "the mode the discoveries store is checked against"},
	"internal/control/agents/memory.go:saveDiscoveries":      {"-", "~/.tego/agents/discoveries.json: the programs a scan found"},
	"internal/control/ledgerview/record.go:Mode":             {"-", "reports a mode; writes nothing"},
	"internal/control/cli/serve.go:copySeverityFile":         {"-", "the person's severity rules, copied beside the chain anchor"},
	"internal/control/web/severity.go:writeSeverityFile":     {"-", "the person's severity rules"},
	"internal/setup/held.go:makeHeldFile":                    {"-", "a file of an agent's own folder with the text that reads as if it were not there (agentknow.Held.Text)"},

	// The line written ahead of a declared unit's start; the unit then writes its log there, the link in it.
	"internal/cli/dashboard_declared.go:startDeclaredDashboard": {".tego/dashboard.log", ""},
}

// modeSites is the "file.go:Func" of every function in internal/cli, internal/control and internal/setup (tests left
// out) that names the mode 0600 or 0400 or calls os.CreateTemp.
func modeSites(t *testing.T) []string {
	t.Helper()
	root := filepath.Join("..", "..")
	seen := map[string]bool{}
	for _, dir := range []string{"internal/cli", "internal/control", "internal/setup"} {
		if _, err := os.Stat(filepath.Join(root, dir)); err != nil {
			continue // a package the public tree does not have
		}
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			for _, decl := range file.Decls {
				name := "<package level>"
				switch d := decl.(type) {
				case *ast.FuncDecl:
					name = d.Name.Name
				case *ast.GenDecl: // var guideSetupToken = func(...) {...}
					if len(d.Specs) == 1 {
						if v, ok := d.Specs[0].(*ast.ValueSpec); ok && len(v.Names) == 1 {
							name = v.Names[0].Name
						}
					}
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.BasicLit:
						if n.Kind != token.INT {
							return true
						}
						switch strings.ToLower(n.Value) {
						case "0600", "0o600", "0400", "0o400":
							seen[filepath.ToSlash(rel)+":"+name] = true
						}
					case *ast.SelectorExpr:
						if n.Sel.Name == "CreateTemp" {
							seen[filepath.ToSlash(rel)+":"+name] = true
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var out []string
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// TestTegoWrittenSecrets: every file Tego writes that holds a credential is on the built-in read-deny list or under a
// folder that is. The v0.2.0 candidates saved every agent sign-in in ~/.config/tego/agent.env and denied the vendors'
// stores of the same tokens but not that copy, so any run read them all (ADR 0067, amendment of 2026-12-01).
// Two halves. A scan of the packages that write Tego's own files fails for a function that makes a private file (0600,
// 0400, os.CreateTemp) and is not classified above, and for a classification of a function that is gone, so a new file
// is placed before it ships. And each secret there is compiled against a home, present and absent, and its read is
// refused at every enforcing tier.
func TestTegoWrittenSecrets(t *testing.T) {
	secrets := map[string]bool{}
	for _, s := range tegoSecrets {
		secrets[s.rel] = true
	}
	found := map[string]bool{}
	for _, site := range modeSites(t) {
		found[site] = true
		c, ok := tegoModeSites[site]
		switch {
		case !ok:
			t.Errorf("%s makes a private file and is not classified: add it to tegoModeSites, as the secret it writes (and, for a new secret, to tegoSecrets, so a row or ~/.tego protects it) or as \"-\" with the reason it holds no credential", site)
		case c[0] != "-" && !secrets[c[0]]:
			t.Errorf("%s writes %s, which is not in tegoSecrets", site, c[0])
		case c[0] == "-" && c[1] == "":
			t.Errorf("%s: a file with no secret needs its reason", site)
		}
	}
	for site := range tegoModeSites {
		// The public tree lacks the files of the private layers, so a classified function whose file is not in this tree is
		// not stale here.
		file, _, _ := strings.Cut(site, ":")
		if _, err := os.Stat(filepath.Join("..", "..", file)); err != nil {
			continue
		}
		if !found[site] {
			t.Errorf("tegoModeSites classifies %s, which no longer makes a private file: remove it", site)
		}
	}
	for _, s := range tegoSecrets {
		written := false
		for _, c := range tegoModeSites {
			written = written || c[0] == s.rel
		}
		if !written && !writtenElsewhere[s.rel] {
			t.Errorf("tegoSecrets lists %s, which no classified function writes", s.rel)
		}
	}

	for _, present := range []bool{true, false} {
		name := "absent"
		if present {
			name = "present"
		}
		t.Run(name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			if present {
				for _, s := range tegoSecrets {
					p := filepath.Join(f.Home, s.rel)
					if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte("SECRET"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			m, _, err := loadMachine(config.TrustAbort)
			if err != nil {
				t.Fatal(err)
			}
			opts := append([]agent.CompileOption{agent.WithHome(f.Home)}, anchorCompileOptions(m)...)
			fx := contracttest.Build(t, "version: 0\nname: fixture\ncommand: [fixture]\n", nil, opts...)
			for _, s := range tegoSecrets {
				p := filepath.Join(f.Home, s.rel)
				for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
					got := fx.Rules.Evaluate(agent.Action{Kind: agent.ActionFSRead, Path: p}, tier)
					if got.Verdict != agent.VerdictRefused {
						t.Errorf("tier %s: a run reads ~/%s (%s), %q (%s); it is protected by %s", tier, s.rel, s.holds, got.Verdict, got.Rule, s.protect)
					}
				}
			}
		})
	}
}
