// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// tego update downloads the installer script itself and runs it only when the whole script came: a failed or cut download
// says "Not updated" and changes nothing.

const notUpdated = "Not updated: the download failed"

func TestUpdateSaysNotUpdatedWhenTheDownloadFails(t *testing.T) {
	for name, set := range map[string]func(r *updateRig){
		"curl failed": func(r *updateRig) { r.fetchErr = errors.New("curl stopped with status 22") },
		"nothing came": func(r *updateRig) {
			r.script = nil
		},
	} {
		r := newUpdateRig("v0.1.3")
		set(r)
		code := r.run("y\n")
		out := r.out.String()
		if code == identity.ExitOK || code != identity.ExitError {
			t.Errorf("%s: exit %d, want a failure status (%d)\n%s", name, code, identity.ExitError, out)
		}
		if len(r.ran) != 0 {
			t.Errorf("%s: a script was run after a failed download", name)
		}
		if !strings.Contains(out, notUpdated) || !strings.Contains(out, "Nothing was changed.") {
			t.Errorf("%s: the screen lacks %q:\n%s", name, notUpdated, out)
		}
		if strings.Contains(out, "found nothing to change") || strings.Contains(out, "Tego was updated") {
			t.Errorf("%s: a failed download is reported as success:\n%s", name, out)
		}
	}
}

// A fake curl and the real download and run steps: nothing reaches sh unless curl said it finished.
func fakeCurlDir(t *testing.T, body string, rc int) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "body"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncat \"$(dirname \"$0\")/body\"\nexit " + strconv.Itoa(rc) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTheDownloadAndTheScriptAreTwoStepsOfTegos(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "ran")
	script := "echo ran > " + mark + "\n"
	cases := []struct {
		name string
		body string
		rc   int
		ok   bool
	}{
		{"whole script", script, 0, true},
		{"curl failed and printed a part", script[:10], 22, false},
		{"connection cut in the middle", "echo 1\n" + script[:8], 18, false},
		{"curl returned nothing", "", 0, false},
	}
	for _, c := range cases {
		os.Remove(mark)
		dir := fakeCurlDir(t, c.body, c.rc)
		tools := &installerTools{environ: []string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=/home/u"}, stderr: &bytes.Buffer{}, stdout: &bytes.Buffer{}}
		r := newUpdateRig("v0.1.3")
		r.env.fetchInstaller, r.env.runInstaller = tools.fetchInstaller, tools.runInstaller
		code := r.run("y\n")
		_, ranErr := os.Stat(mark)
		switch {
		case c.ok && (code != identity.ExitOK || ranErr != nil):
			t.Errorf("%s: exit %d, the script ran: %v\n%s", c.name, code, ranErr == nil, r.out)
		case !c.ok && (code != identity.ExitError || ranErr == nil || !strings.Contains(r.out.String(), notUpdated)):
			t.Errorf("%s: exit %d, a script ran: %v\n%s", c.name, code, ranErr == nil, r.out)
		}
	}
}

// A planted curl in a folder on PATH that is not absolute (the current folder) is never the one that runs.
func TestUpdateDoesNotRunACurlFoundThroughARelativePathEntry(t *testing.T) {
	good := fakeCurlDir(t, "echo ok\n", 0)
	planted := t.TempDir()
	mark := filepath.Join(t.TempDir(), "planted-ran")
	if err := os.WriteFile(filepath.Join(planted, "curl"), []byte("#!/bin/sh\necho planted > "+mark+"\necho 'echo bad'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(planted)
	for _, path := range []string{".:" + good + ":/usr/bin:/bin", ":" + good + ":/usr/bin:/bin", "./:" + good + ":/usr/bin:/bin", "bin:" + good + ":/usr/bin:/bin"} {
		tools := &installerTools{environ: []string{"PATH=" + path}, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
		got, err := tools.fetchInstaller(context.Background(), "https://example.invalid/install.sh")
		if err != nil || string(got) != "echo ok\n" {
			t.Errorf("PATH=%s: %q, %v", path, got, err)
		}
		if _, err := os.Stat(mark); err == nil {
			t.Fatalf("PATH=%s: the curl of the current folder ran", path)
		}
	}
	// nothing found on the absolute entries at all: an error, not a fall back to the current folder
	tools := &installerTools{environ: []string{"PATH=.:/nonexistent"}, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	if _, err := tools.fetchInstaller(context.Background(), "https://example.invalid/install.sh"); err == nil {
		t.Errorf("a curl found only in the current folder was accepted")
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatalf("the curl of the current folder ran")
	}
}

// The installer gets a PATH with no relative entry, whatever PATH the person has.
func TestTheInstallerIsGivenAPathWithoutRelativeEntries(t *testing.T) {
	r := newUpdateRig("v0.1.3")
	r.env.environ = []string{"PATH=.:/usr/bin::bin:/bin"}
	r.run("y\n")
	if len(r.envs) != 1 || strings.Join(envNamed(r.envs[0], "PATH"), "") != "/usr/bin:/bin" {
		t.Errorf("the installer's PATH: %q", r.envs)
	}
}

func TestUpdateStopsWhenTegoVersionIsExportedAndNoVersionIsNamed(t *testing.T) {
	r := newUpdateRig("v0.2.0")
	r.env.environ = append(r.env.environ, "TEGO_VERSION=v0.1.3")
	code := r.run("y\n")
	out := r.out.String()
	if code != identity.ExitUsage || len(r.urls) != 0 || len(r.ran) != 0 {
		t.Fatalf("exit %d, downloaded %q, ran %q\n%s", code, r.urls, r.ran, out)
	}
	want := "TEGO_VERSION is set in your environment to v0.1.3: use tego update --version v0.1.3, or unset it."
	if !strings.Contains(out, want) || strings.Contains(out, "Run it now?") {
		t.Errorf("the screen lacks %q or asks a question:\n%s", want, out)
	}
	// --check stops too: the line it would show is not the one that would run
	r = newUpdateRig("v0.2.0")
	r.env.environ = append(r.env.environ, "TEGO_VERSION=v0.1.3")
	r.env.check = true
	if code := r.run(""); code != identity.ExitUsage || !strings.Contains(r.out.String(), want) {
		t.Errorf("--check: exit %d\n%s", code, r.out)
	}
	// named on the command line, the older version still needs the typed yes, and is the one installed
	r = newUpdateRig("v0.2.0")
	r.env.environ = append(r.env.environ, "TEGO_VERSION=v0.1.3")
	r.env.want = "v0.1.3"
	if r.run("y\n"); len(r.ran) != 0 {
		t.Errorf("an older version ran without the typed yes")
	}
	r = newUpdateRig("v0.2.0")
	r.env.environ = append(r.env.environ, "TEGO_VERSION=v0.1.3")
	r.env.want = "v0.2.1"
	r.run("y\n")
	if len(r.envs) != 1 || strings.Join(envNamed(r.envs[0], "TEGO_VERSION"), ",") != "v0.2.1" {
		t.Errorf("the exported TEGO_VERSION reached the installer beside the named one: %q", r.envs)
	}
	// an empty one is no setting
	r = newUpdateRig("v0.2.0")
	r.env.environ = append(r.env.environ, "TEGO_VERSION=")
	if code := r.run("y\n"); code != identity.ExitOK || len(r.ran) != 1 {
		t.Errorf("an empty TEGO_VERSION stopped the update: exit %d\n%s", code, r.out)
	}
}

func TestUpdateShowsTheInstallerSettingsItFindsInTheEnvironmentBeforeAsking(t *testing.T) {
	r := newUpdateRig("v0.2.0")
	r.env.environ = append(r.env.environ,
		"TEGO_BASE_URL=https://mirror.example/tego", "TEGO_VERIFY=sha256", "TEGO_YES=1", "TEGO_CHECKSUMS_SHA256=abc", "TEGO_API_URL=https://mirror.example/api",
		"TEGO_TEST_SYSROOT=/somewhere", "TEGO_TEST_HTTP=1", "TEGO_SOMETHING_ELSE=x", "TEGO_PREFIX=/elsewhere/bin", "TEGO_MAX_TIME=30")
	code := r.run("y\n")
	out := r.out.String()
	if code != identity.ExitOK || len(r.ran) != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	ask := strings.Index(out, "Run it now?")
	head := "The installer will also use these settings from your environment:"
	at := strings.Index(out, head)
	if at < 0 || ask < 0 || at > ask {
		t.Fatalf("the settings are not shown before the question:\n%s", out)
	}
	for _, want := range []string{"\n    TEGO_BASE_URL=https://mirror.example/tego\n", "\n    TEGO_VERIFY=sha256\n", "\n    TEGO_YES=1\n", "\n    TEGO_CHECKSUMS_SHA256=abc\n", "\n    TEGO_API_URL=https://mirror.example/api\n"} {
		if !strings.Contains(out[at:ask], want) {
			t.Errorf("the settings list lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "TEGO_TEST_") || strings.Contains(out, "TEGO_SOMETHING_ELSE") {
		t.Errorf("a test or unknown setting is shown:\n%s", out)
	}
	// what the installer is given: the shown settings, the folder and no other TEGO_ name
	env := r.envs[0]
	for _, want := range []string{"TEGO_BASE_URL=https://mirror.example/tego", "TEGO_VERIFY=sha256", "TEGO_YES=1", "TEGO_CHECKSUMS_SHA256=abc", "TEGO_API_URL=https://mirror.example/api", "TEGO_MAX_TIME=30", "TEGO_PREFIX=/home/u/.local/bin"} {
		if !hasEnv(env, want) {
			t.Errorf("the installer is not given %s: %q", want, env)
		}
	}
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "TEGO_TEST_") || name == "TEGO_SOMETHING_ELSE" {
			t.Errorf("the installer is given %s", kv)
		}
	}
	if got := envNamed(env, "TEGO_PREFIX"); len(got) != 1 {
		t.Errorf("TEGO_PREFIX is set %d times: %q", len(got), got)
	}
	// a TEGO_PREFIX of another folder is said, and not used: this tego is updated where it is
	if !strings.Contains(out, "TEGO_PREFIX is set to /elsewhere/bin in your environment; tego update ignores it and updates the folder it runs from, ~/.local/bin.") {
		t.Errorf("a different TEGO_PREFIX is not said:\n%s", out)
	}
	// none of it: no heading
	r = newUpdateRig("v0.2.0")
	r.run("y\n")
	if strings.Contains(r.out.String(), head) {
		t.Errorf("settings are announced with none set:\n%s", r.out)
	}
	if !hasEnv(r.envs[0], "TEGO_PREFIX=/home/u/.local/bin") {
		t.Errorf("TEGO_PREFIX is not set explicitly for the default folder: %q", r.envs[0])
	}
	// a value with a control character is shown escaped
	r = newUpdateRig("v0.2.0")
	r.env.environ = append(r.env.environ, "TEGO_BASE_URL=https://x/\x1b]0;t\x07")
	r.run("n\n")
	if strings.ContainsAny(r.out.String(), "\x1b\x07") {
		t.Errorf("a raw control character in a setting reached the screen:\n%q", r.out)
	}
}

// TestTheInstallerComesOverHTTPSOnly: curl takes the installer from no address that is not https, also when it is sent
// on to another one.
func TestTheInstallerComesOverHTTPSOnly(t *testing.T) {
	dir := t.TempDir()
	asked := filepath.Join(dir, "asked")
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+asked+"\necho script\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	tools := &installerTools{environ: []string{"PATH=" + dir + ":/usr/bin:/bin"}, stderr: &bytes.Buffer{}, stdout: &bytes.Buffer{}}
	const url = "https://example.com/install.sh"
	if _, err := tools.fetchInstaller(t.Context(), url); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(asked)
	if want := "-fsSL\n--proto\n=https\n--proto-redir\n=https\n--\n" + url + "\n"; err != nil || string(got) != want {
		t.Errorf("curl was asked with %q (%v), want %q", got, err, want)
	}
}
