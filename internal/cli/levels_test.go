// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// basicOnly describes, for one test, a build without Plus and Max. Package state: such a test does not run in parallel.
func basicOnly(t *testing.T) {
	t.Helper()
	was := rootLevels
	rootLevels = func() bool { return false }
	t.Cleanup(func() { rootLevels = was })
}

// withoutCommand takes a command out of the table for one test, as a source tree without its file has it.
func withoutCommand(t *testing.T, name string) {
	t.Helper()
	mk, there := commandTable[name]
	if !there {
		return
	}
	delete(commandTable, name)
	t.Cleanup(func() { commandTable[name] = mk })
}

// TestHelpOfABuildWithBasicAlone: the page is its golden file, and it differs from the full build's by the lines of the
// commands that need the levels and by nothing else.
func TestHelpOfABuildWithBasicAlone(t *testing.T) {
	_, full, _ := run(t, "help", "-a")
	basicOnly(t)
	code, basic, errs := run(t, "help", "-a")
	if code != identity.ExitOK || errs != "" {
		t.Fatalf("tego help -a: exit %d stderr %q", code, errs)
	}
	golden := filepath.Join("testdata", "help-all-basic.golden")
	if *updateGolden {
		if err := os.WriteFile(golden, []byte(basic), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile(golden); err != nil || basic != string(want) {
		t.Errorf("tego help -a differs from %s (%v):\n%s", golden, err, basic)
	}
	var gone []string
	kept := strings.Split(basic, "\n")
	for _, line := range strings.Split(full, "\n") {
		if len(kept) > 0 && kept[0] == line {
			kept = kept[1:]
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		gone = append(gone, name)
	}
	slices.Sort(gone)
	if want := slices.Sorted(maps.Keys(needRootLevels)); !slices.Equal(gone, want) || len(kept) != 0 {
		t.Errorf("the page of a build with Basic alone lacks %v and adds %q, want it to lack %v", gone, kept, want)
	}
}

// TestACommandThatNeedsTheLevelsSaysSo: typed anyway, with any arguments or a request for its help, it says in one
// sentence what is missing and what to do, starts nothing and exits 125.
func TestACommandThatNeedsTheLevelsSaysSo(t *testing.T) {
	basicOnly(t)
	for name, why := range needRootLevels {
		for _, args := range [][]string{{name}, {name, "-h"}, {name, "run-1", "read", "/etc/hosts", "--yes"}, {"help", name}} {
			code, out, errs := run(t, args...)
			if code != identity.ExitError || out != "" || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "tego "+name+": "+why) {
				t.Errorf("tego %s: exit %d, stdout %q, stderr %q", strings.Join(args, " "), code, out, errs)
			}
		}
		if !strings.Contains(why, "Plus") || !strings.Contains(why, "Basic only") {
			t.Errorf("the sentence for tego %s does not say what is missing: %s", name, why)
		}
	}
}

// TestTheMachinePageListsNoRootCheck: tego machine lists the warm-up of the root levels only where they are.
func TestTheMachinePageListsNoRootCheck(t *testing.T) {
	if _, out, _ := run(t, "machine"); !strings.Contains(out, "machine warm") {
		t.Errorf("the full build's page lacks it:\n%s", out)
	}
	basicOnly(t)
	if code, out, _ := run(t, "machine"); code != identity.ExitOK || strings.Contains(out, "warm") || !strings.Contains(out, "machine test") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// TestACommandTheTreeLeavesOutSaysSo: a source tree without a command's file neither lists it nor calls it unknown.
func TestACommandTheTreeLeavesOutSaysSo(t *testing.T) {
	for name, why := range absentCommands {
		withoutCommand(t, name)
		if _, help, _ := run(t, "help", "-a"); strings.Contains(help, "   "+name+" ") {
			t.Errorf("tego help -a lists %s", name)
		}
		code, out, errs := run(t, name, "list", "run-1")
		if code != identity.ExitError || out != "" || strings.Count(errs, "\n") != 1 || !strings.Contains(errs, "tego "+name+": "+why) {
			t.Errorf("tego %s: exit %d, stdout %q, stderr %q", name, code, out, errs)
		}
	}
}

// TestNoFlagOffersALevelTheBuildLacks: no command's usage names a tier, or Adjustable, that this build cannot run.
func TestNoFlagOffersALevelTheBuildLacks(t *testing.T) {
	names := func() (offering []string) {
		for _, c := range commands() {
			if c.Raw != nil || c.Hidden {
				continue
			}
			_, out, errs := run(t, c.Name, "-h")
			for _, word := range []string{"cgroup|", "|cgroup", "bpflsm", "adjustable"} {
				if strings.Contains(out+errs, word) {
					offering = append(offering, c.Name+": "+word)
				}
			}
		}
		return offering
	}
	if len(names()) == 0 {
		t.Fatal("the full build offers no tier in any usage: this test reads nothing")
	}
	basicOnly(t)
	if got := names(); len(got) != 0 {
		t.Errorf("a build with Basic alone offers %q", got)
	}
}

// TestRulesCreateRefusesAdjustableWithoutTheLevels: nothing is written, and the sentence says what works instead.
func TestRulesCreateRefusesAdjustableWithoutTheLevels(t *testing.T) {
	basicOnly(t)
	dir := t.TempDir()
	code, _, errs := run(t, "rules", "create", "--live-mode", "adjustable", dir)
	if code != identity.ExitUsage || !strings.Contains(errs, adjustableNeeds) {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("it left %v (%v)", left, err)
	}
}

// TestRefusedRulesNamesWhatAnUpdateWouldStop: the saved rules files that ask for a part this tego has not are named, one
// line each with what they ask for; the others are not, and a tego with every part names none.
func TestRefusedRulesNamesWhatAnUpdateWouldStop(t *testing.T) {
	w := newRegistryWorld(t)
	agents, profiles := filepath.Join(w.user, registry.AgentsDir), filepath.Join(filepath.Dir(w.user), "profiles")
	for _, dir := range []string{agents, profiles} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	configure := func(more string) {
		t.Helper()
		text := "ledger_root: " + w.runs + "\nregistry: " + w.user + "\nprofiles: " + profiles + "\n" + more
		if err := os.WriteFile(os.Getenv("TEGO_CONFIG"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	configure("")
	if err := os.WriteFile(filepath.Join(profiles, "team.yaml"), []byte("version: 0\nname: team\ntier: cgroup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirs, users, euid := systemUnitDirs, userUnitDirs, processEUID
	t.Cleanup(func() { systemUnitDirs, userUnitDirs, processEUID = dirs, users, euid })
	systemUnitDirs, userUnitDirs, processEUID = nil, nil, func() int { return 1000 }
	t.Setenv("HOME", t.TempDir())
	const models = "models:\n  - {provider: openai, host: api.openai.com"
	for name, text := range map[string]string{
		"auto": "tier: auto\n", "basic": "tier: landlock\n", "plus": "tier: cgroup\n", "max": "tier: bpflsm\nlive: {mode: adjustable}\n",
		"plain":  models + "}\n",
		"routed": models + ", routes: [{name: corp, host: proxy.example, port: 443}]}\n",
		"broken": "tier: [\n",
		"kernel": "fs: {assurance: kernel}\nnet: {assurance: kernel}\nexec: {assurance: kernel}\n",
		"member": "extends: team\n",
	} {
		if err := os.WriteFile(filepath.Join(agents, name+".yaml"), []byte("version: 0\nname: "+name+"\ncommand: [sh]\n"+text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	was := agent.LiveModelRoutes
	t.Cleanup(func() { agent.LiveModelRoutes = was })
	agent.LiveModelRoutes = true
	if code, out, errs := run(t, "refused-rules"); code != identity.ExitOK || out != "" || errs != "" {
		t.Errorf("with every part: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	basicOnly(t)
	agent.LiveModelRoutes = false
	const end = "note=End the agents that run at Plus or Max, and those that tego adopt took over, before you go on: this version cannot tighten or release them.\n" +
		"note=The versions with Plus and Max are outdated and no longer offered: after this update you cannot go back to yours.\n"
	const kernel = "refused=kernel (fs.assurance: kernel, net.assurance: kernel, exec.assurance: kernel)\n"
	const tiers = kernel + "refused=max (tier: bpflsm, live.mode: adjustable)\nrefused=member (tier: cgroup)\nrefused=plus (tier: cgroup)\nrefused=routed (models: routes:)\n"
	for _, tc := range []struct{ machine, want string }{
		{"", tiers + end},
		// The machine's own tier decides for each file that names none, and lowers one that asks for more, as before.
		{"tier: cgroup\n", "refused=rules that name no tier (" + os.Getenv("TEGO_CONFIG") + ":4 asks for tier: cgroup)\n" + tiers + end},
		{"tier: landlock\n", kernel + "refused=max (live.mode: adjustable)\nrefused=routed (models: routes:)\n" + end},
	} {
		configure(tc.machine)
		if code, out, errs := run(t, "refused-rules"); code != identity.ExitOK || out != tc.want || errs != "" {
			t.Errorf("machine %q: exit %d, stderr %q, stdout\n%swant\n%s", tc.machine, code, errs, out, tc.want)
		}
	}
}

// TestRootLevelsAsksTheBuild: production's answer is the build's (TestMain stands in for it everywhere else).
func TestRootLevelsAsksTheBuild(t *testing.T) {
	if got, want := builtRootLevels(), enforce.Buildable(backend.TierCgroup) == nil; got != want {
		t.Errorf("rootLevels says %v, the build %v", got, want)
	}
}
