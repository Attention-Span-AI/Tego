// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

type updateRig struct {
	env      *updateEnv
	out      *bytes.Buffer
	urls     []string   // the addresses the script was asked from
	ran      []string   // the addresses whose script was then run
	envs     [][]string // the environment each run was given
	scripts  [][]byte   // the script each run was given
	script   []byte     // what a download returns
	fetchErr error
	rc       int
	runErr   error
	replaced bool
	live     []string
	liveErr  error
}

func newUpdateRig(version string) *updateRig {
	r := &updateRig{out: &bytes.Buffer{}, replaced: true, script: []byte("echo installed\n")}
	r.env = &updateEnv{
		version: version, self: "/home/u/.local/bin/tego", home: "/home/u",
		out: r.out, errOut: &bytes.Buffer{}, interactive: true,
		environ: []string{"PATH=/usr/bin:/bin", "HOME=/home/u"},
		fetchInstaller: func(_ context.Context, url string) ([]byte, error) {
			r.urls = append(r.urls, url)
			return r.script, r.fetchErr
		},
		runInstaller: func(_ context.Context, script []byte, env []string) (int, error) {
			r.ran = append(r.ran, r.urls[len(r.urls)-1])
			r.envs = append(r.envs, env)
			r.scripts = append(r.scripts, script)
			return r.rc, r.runErr
		},
		live:     func(context.Context) ([]string, error) { return r.live, r.liveErr },
		replaced: func() bool { return r.replaced },
	}
	return r
}

func (r *updateRig) run(input string) int {
	r.out.Reset()
	r.env.in = strings.NewReader(input)
	return runUpdate(context.Background(), r.env)
}

const guideLatestLine = "curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh"

// latestURL and tagURL are the addresses tego update downloads the installer from: the ones the guide's lines name.
const latestURL = "https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh"

func tagURL(tag string) string {
	return "https://github.com/Attention-Span-AI/Tego/releases/download/" + tag + "/install.sh"
}

// hasEnv reports whether the environment holds exactly name=value.
func hasEnv(env []string, nameValue string) bool {
	for _, kv := range env {
		if kv == nameValue {
			return true
		}
	}
	return false
}

// envNamed returns the values of name in env.
func envNamed(env []string, name string) []string {
	var out []string
	for _, kv := range env {
		if strings.HasPrefix(kv, name+"=") {
			out = append(out, strings.TrimPrefix(kv, name+"="))
		}
	}
	return out
}

func TestUpdateOnATerminalYesRunsTheGuidesLineAndSaysWhatStaysUntouched(t *testing.T) {
	r := newUpdateRig("v0.1.3")
	if code := r.run("y\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if len(r.ran) != 1 || r.ran[0] != latestURL {
		t.Fatalf("the installer's script that ran came from %q (want the guide's address, %q)", r.ran, latestURL)
	}
	out := r.out.String()
	for _, want := range []string{"Tego v0.1.3 is installed in ~/.local/bin.", guideLatestLine, "tego update adds none", "Run it now? [Y/n]", "Tego was updated. Your records, contracts and saved sign-ins were not touched."} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "release candidate") {
		t.Errorf("a release is told it is a candidate:\n%s", out)
	}
}

func TestUpdateOnATerminalNoRunsNothing(t *testing.T) {
	r := newUpdateRig("v0.1.3")
	if code := r.run("n\n"); code != identity.ExitOK || len(r.ran) != 0 || !strings.Contains(r.out.String(), "Nothing was changed.") {
		t.Fatalf("exit %d, ran %q:\n%s", code, r.ran, r.out)
	}
	// Enter is the default, a yes; an input that ends is a no
	r = newUpdateRig("v0.1.3")
	if r.run(""); len(r.ran) != 0 {
		t.Errorf("an input that ended ran the installer")
	}
}

func TestUpdateWithNoTerminalPrintsTheLineAndSaysAPersonMustAct(t *testing.T) {
	r := newUpdateRig("v0.1.3")
	r.env.interactive = false
	code := r.run("")
	out := r.out.String()
	if code != identity.ExitUsage || len(r.ran) != 0 {
		t.Fatalf("exit %d, ran %q\n%s", code, r.ran, out)
	}
	if !strings.Contains(out, guideLatestLine) || !strings.Contains(out, "runs in a terminal. Run the line above yourself.") {
		t.Errorf("no line, or no word that a person must act:\n%s", out)
	}
}

func TestUpdateCheckOnlyReportsAndChangesNothing(t *testing.T) {
	for _, interactive := range []bool{true, false} {
		r := newUpdateRig("v0.2.0")
		r.env.check, r.env.interactive = true, interactive
		code := r.run("y\n")
		out := r.out.String()
		if code != identity.ExitOK || len(r.ran) != 0 || strings.Contains(out, "Run it now?") {
			t.Fatalf("--check (terminal %v): exit %d, ran %q\n%s", interactive, code, r.ran, out)
		}
		if !strings.Contains(out, "Tego v0.2.0 is installed in ~/.local/bin.") || !strings.Contains(out, guideLatestLine) {
			t.Errorf("--check does not report the version, the place and the line:\n%s", out)
		}
	}
}

// Until the release after a candidate is out, the latest-release address serves an OLDER release's own installer
// (v0.1.3's installs over a newer Tego without asking). From a candidate that line must never run or be shown.
func TestUpdateOnACandidateNeverRunsTheLatestReleaseLine(t *testing.T) {
	for _, answer := range []string{"y\n", "yes\n", "\n"} {
		r := newUpdateRig("v0.2.0-rc.4")
		code := r.run(answer)
		out := r.out.String()
		if len(r.ran) != 0 {
			t.Fatalf("answer %q: a candidate ran %q", answer, r.ran)
		}
		if code != identity.ExitUsage {
			t.Errorf("answer %q: exit %d, want %d (a person must name a version)\n%s", answer, code, identity.ExitUsage, out)
		}
		if strings.Contains(out, "releases/latest") || strings.Contains(out, "Run it now?") {
			t.Errorf("a candidate is shown or offered the latest-release line:\n%s", out)
		}
		for _, want := range []string{"Tego v0.2.0-rc.4 is installed in ~/.local/bin.", "This is a release candidate.", releasesPage,
			"tego update --version vX.Y.Z", "or v0.2.0 once it is released", "Nothing was changed."} {
			if !strings.Contains(out, want) {
				t.Errorf("the candidate's screen lacks %q:\n%s", want, out)
			}
		}
	}
	// --check on a candidate reports the same and is not an error
	r := newUpdateRig("v0.2.0-rc.4")
	r.env.check = true
	if code := r.run(""); code != identity.ExitOK || len(r.ran) != 0 || strings.Contains(r.out.String(), "releases/latest") {
		t.Errorf("--check on a candidate: exit %d, ran %q\n%s", code, r.ran, r.out)
	}
	// a newer candidate, and the release itself, are asked for by name, with the guide's own line for that tag
	for _, tag := range []string{"v0.2.0-rc.5", "v0.2.0-rc.10", "v0.2.0"} {
		r = newUpdateRig("v0.2.0-rc.4")
		r.env.want = tag
		if code := r.run("y\n"); code != identity.ExitOK {
			t.Fatalf("--version %s: exit %d\n%s", tag, code, r.out)
		}
		if len(r.ran) != 1 || r.ran[0] != tagURL(tag) || !hasEnv(r.envs[0], "TEGO_VERSION="+tag) {
			t.Errorf("--version %s ran %q with %q, want the script at %s and TEGO_VERSION=%s", tag, r.ran, r.envs, tagURL(tag), tag)
		}
		want := "curl -fsSL " + tagURL(tag) + " | TEGO_VERSION=" + tag + " sh"
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("--version %s: the screen does not show the guide's line %q:\n%s", tag, want, r.out)
		}
		if strings.Contains(r.out.String(), "OLDER") {
			t.Errorf("--version %s is called older than v0.2.0-rc.4:\n%s", tag, r.out)
		}
	}
}

// An older release's installer may not ask before it goes over a newer Tego, so tego asks, and only the word yes counts.
func TestUpdateToAnOlderVersionNeedsATypedYes(t *testing.T) {
	for _, c := range []struct{ have, want string }{{"v0.2.0-rc.4", "v0.1.3"}, {"v0.2.0", "v0.2.0-rc.4"}, {"v0.2.0-rc.10", "v0.2.0-rc.9"}} {
		for _, answer := range []string{"y\n", "\n", "Y\n", "no\n", ""} {
			r := newUpdateRig(c.have)
			r.env.want = c.want
			code := r.run(answer)
			out := r.out.String()
			if len(r.ran) != 0 || code != identity.ExitOK || !strings.Contains(out, "Nothing was changed.") {
				t.Errorf("%s over %s, answer %q: exit %d, ran %q\n%s", c.want, c.have, answer, code, r.ran, out)
			}
			if !strings.Contains(out, c.want+" is OLDER than the Tego you have") || !strings.Contains(out, "Type yes to do it") {
				t.Errorf("%s over %s: the screen does not say it is older or ask for the word:\n%s", c.want, c.have, out)
			}
		}
		r := newUpdateRig(c.have)
		r.env.want = c.want
		if code := r.run("yes\n"); code != identity.ExitOK || len(r.ran) != 1 || !hasEnv(r.envs[0], "TEGO_VERSION="+c.want) {
			t.Errorf("%s over %s, typed yes: exit %d, ran %q\n%s", c.want, c.have, code, r.ran, r.out)
		}
		r = newUpdateRig(c.have)
		r.env.want, r.env.check = c.want, true
		if code := r.run("yes\n"); code != identity.ExitOK || len(r.ran) != 0 || !strings.Contains(r.out.String(), "is OLDER than") {
			t.Errorf("%s over %s, --check: exit %d, ran %q\n%s", c.want, c.have, code, r.ran, r.out)
		}
	}
}

func TestReleaseNamesAreOrderedAsVersions(t *testing.T) {
	order := []string{"v0.1.3", "v0.2.0-alpha", "v0.2.0-alpha.1", "v0.2.0-rc.1", "v0.2.0-rc.4", "v0.2.0-rc.10", "v0.2.0-rc.10.1", "v0.2.0-rc.x",
		"v0.2.0", "v0.2.1-rc.1", "v0.2.1", "v0.10.0", "v1.0.0-rc.1", "v1.0.0", "v10.0.0"}
	for i, a := range order {
		for j, b := range order {
			got, want := compareRelease(a, b), 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("compareRelease(%s, %s) = %d, want %d", a, b, got, want)
			}
		}
	}
	if compareRelease("v0.2.0-rc.04", "v0.2.0-rc.4") != 0 || compareRelease("v01.2.0", "v1.2.0") != 0 {
		t.Error("leading zeros change the order")
	}
}

// The update screen has no step column: every line starts two spaces in, and a detail or a command four.
func TestTheUpdateScreenHasTwoLevelsOfIndent(t *testing.T) {
	screens := map[string]*updateRig{"candidate": newUpdateRig("v0.2.0-rc.4"), "release": newUpdateRig("v0.2.0"), "named": newUpdateRig("v0.2.0-rc.4")}
	screens["named"].env.want = "v0.2.0-rc.5"
	screens["settings"] = newUpdateRig("v0.2.0")
	screens["settings"].env.environ = append(screens["settings"].env.environ, "TEGO_BASE_URL=https://mirror.example/t", "TEGO_VERIFY=sha256", "TEGO_PREFIX=/elsewhere")
	screens["failed"] = newUpdateRig("v0.2.0")
	screens["failed"].fetchErr = errors.New("curl stopped with status 22")
	screens["release"].live = []string{"demo (r-1)"}
	for name, r := range screens {
		r.run("y\n")
		for _, line := range strings.Split(strings.TrimRight(r.out.String(), "\n"), "\n") {
			if line == "" {
				continue
			}
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if indent != 2 && indent != 4 {
				t.Errorf("%s: a line starts %d spaces in, want 2 or 4: %q", name, indent, line)
			}
		}
		if out := r.out.String(); !strings.Contains(out, "\n  Tego v0.2.0") || strings.Contains(out, "           ") {
			t.Errorf("%s: the first line is not two spaces in, or a line is under the guide's step column:\n%s", name, out)
		}
	}
	for _, want := range []string{"\n    tego update --version vX.Y.Z\n", "\n  To move to one of them, name it:\n"} {
		if out := screens["candidate"].out.String(); !strings.Contains(out, want) {
			t.Errorf("the candidate's screen lacks %q:\n%s", want, out)
		}
	}
	if out := screens["named"].out.String(); !strings.Contains(out, "\n    curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0-rc.5/install.sh | TEGO_VERSION=v0.2.0-rc.5 sh\n") {
		t.Errorf("the installer's line is not four spaces in:\n%s", out)
	}
}

func TestUpdateRefusesAVersionTheInstallerWouldNotTake(t *testing.T) {
	for _, bad := range []string{"latest", "0.2.0", "v0.2", "v0.2.0; rm -rf ~", "v0.2.0 && x", "$(id)"} {
		r := newUpdateRig("v0.1.3")
		r.env.want = bad
		if code := r.run("y\n"); code != identity.ExitUsage || len(r.ran) != 0 {
			t.Errorf("--version %q: exit %d, ran %q", bad, code, r.ran)
		}
	}
}

func TestUpdateNamesTheRunsThatKeepTheOldBuild(t *testing.T) {
	r := newUpdateRig("v0.1.3")
	r.live = []string{"retriever (r-0a0a-1-aa)", "writer (r-0a0a-2-bb)"}
	if code := r.run("y\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	for _, want := range []string{"2 runs started before the update and are still going on the old build", "retriever (r-0a0a-1-aa)", "writer (r-0a0a-2-bb)", "each keeps the old build until it is restarted"} {
		if !strings.Contains(out, want) {
			t.Errorf("the screen lacks %q:\n%s", want, out)
		}
	}
	r = newUpdateRig("v0.1.3")
	r.live = []string{"one (r-1)"}
	r.run("y\n")
	if !strings.Contains(r.out.String(), "1 run started before the update and is still going") {
		t.Errorf("one run is not said in the singular:\n%s", r.out)
	}
	// none, or nothing replaced: nothing about runs
	r = newUpdateRig("v0.1.3")
	r.run("y\n")
	if strings.Contains(r.out.String(), "still going") {
		t.Errorf("runs are named with none going:\n%s", r.out)
	}
	r = newUpdateRig("v0.1.3")
	r.live, r.replaced = []string{"one (r-1)"}, false
	r.run("y\n")
	if strings.Contains(r.out.String(), "still going") || !strings.Contains(r.out.String(), "found nothing to change here") {
		t.Errorf("the installer changed nothing, yet runs are named or the screen does not say so:\n%s", r.out)
	}
	// it could not tell: it says so, once, and does not guess
	r = newUpdateRig("v0.1.3")
	r.liveErr = errors.New("ledger unreadable")
	r.run("y\n")
	if !strings.Contains(r.out.String(), "Could not tell which runs are still going (ledger unreadable)") {
		t.Errorf("a failed look at the runs is not said:\n%s", r.out)
	}
}

func TestUpdateReportsAnInstallerThatFailed(t *testing.T) {
	r := newUpdateRig("v0.1.3")
	r.rc = 7
	if code := r.run("y\n"); code != identity.ExitError || strings.Contains(r.out.String(), "Tego was updated") || !strings.Contains(r.out.String(), "status 7") {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	r = newUpdateRig("v0.1.3")
	r.runErr = errors.New("no /bin/sh")
	if code := r.run("y\n"); code != identity.ExitError || !strings.Contains(r.out.String(), "Could not run the installer: no /bin/sh") {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
}

func TestUpdateNamesTheFolderWhenTegoIsNotInTheInstallersDefault(t *testing.T) {
	r := newUpdateRig("v0.1.3")
	r.env.self = "/opt/tools/bin/tego"
	r.env.check = true
	r.run("")
	out := r.out.String()
	if !strings.Contains(out, "installed in /opt/tools/bin.") || !strings.Contains(out, "| TEGO_PREFIX=/opt/tools/bin sh") {
		t.Errorf("a tego outside ~/.local/bin is updated by the line for ~/.local/bin:\n%s", out)
	}
	if got := updateLine("v0.2.0", "/o t", "/h/.local/bin"); got != "curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0/install.sh | TEGO_PREFIX='/o t' TEGO_VERSION=v0.2.0 sh" {
		t.Errorf("a folder with a space is not one shell word: %s", got)
	}
}

func TestUpdateDoesNotApplyToABuildFromSource(t *testing.T) {
	for _, v := range []string{"dev", "dev+dirty", "", "v0.2.0-rc.4+dirty extra"} {
		r := newUpdateRig(v)
		if code := r.run("y\n"); code != identity.ExitUsage || len(r.ran) != 0 || !strings.Contains(r.out.String(), "was not installed from a release") {
			t.Errorf("version %q: exit %d, ran %q\n%s", v, code, r.ran, r.out)
		}
	}
}

func TestUpdateOfAProgramInTheNixStoreSaysTheNixWay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		how     nixos.Method
		version string
		want    []string
	}{
		{"module", nixos.System, "v0.2.0-rc.7+nix.5881682", []string{"installed by Nix", "nix flake update tego", "sudo nixos-rebuild switch --flake ."}},
		{"home-manager", nixos.HomeManager, "v0.2.0", []string{"nix flake update tego", "home-manager switch --flake ."}},
		{"nix profile", nixos.Profile, "v0.2.0", []string{"nix profile upgrade tego"}},
		{"unknown", nixos.Unknown, "dev", []string{"nix profile upgrade tego", "nixos-rebuild switch", "home-manager switch"}},
	} {
		for _, check := range []bool{false, true} {
			r := newUpdateRig(tc.version)
			r.env.self = "/nix/store/abc-tego/bin/tego"
			r.env.nix = tc.how
			r.env.check = check
			code := r.run("y\n")
			out := r.out.String()
			if code != identity.ExitUsage || len(r.urls) != 0 || len(r.ran) != 0 {
				t.Errorf("%s check=%v: exit %d, fetched %v, ran %v\n%s", tc.name, check, code, r.urls, r.ran, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("%s check=%v: %q missing:\n%s", tc.name, check, w, out)
				}
			}
			for _, bad := range []string{"was not installed from a release", "curl -fsSL", "TEGO_PREFIX"} {
				if strings.Contains(out, bad) {
					t.Errorf("%s: a Nix install is offered %q:\n%s", tc.name, bad, out)
				}
			}
		}
	}
}
