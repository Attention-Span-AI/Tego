// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/guide/guidetest"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestTegoAloneAtATerminalIsAPage: what a person can type next, exit 0, and nothing made; without a terminal it is the
// usage error it was.
func TestTegoAloneAtATerminalIsAPage(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	before := guidePTYFiles(t, w.Home)
	master, slave := scopePTY(t)
	stdin := os.Stdin
	t.Cleanup(func() { os.Stdin = stdin })
	os.Stdin = slave
	var errs bytes.Buffer
	if code := Main([]string{"tego"}, slave, &errs); code != identity.ExitOK || errs.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, &errs)
	}
	shown := make([]byte, 4096)
	n, err := master.Read(shown)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the page", string(shown[:n]), "Tego gives AI agents rules")

	const want = `
  Tego gives AI agents rules and keeps a record of what they did.

  In ~/bot:
    tego claude       Claude Code · signed in
    tego codex        Codex · you sign in once

    tego dashboard    watch it in your browser
    tego help         everything else

`
	var out bytes.Buffer
	if !startPage(&out) || out.String() != want {
		t.Errorf("the page is\n%s\nwant\n%s", &out, want)
	}
	if after := guidePTYFiles(t, w.Home); len(after) != len(before) {
		t.Errorf("the page changed files: %v, before %v", after, before)
	}

	os.Stdin = stdin
	if code, out, errs := run(t); code != identity.ExitUsage || out != "" || !strings.HasPrefix(errs, "usage: tego") {
		t.Errorf("without a terminal: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

// TestThePageWithNoAgentAndNoProject: what installs an agent, and no folder that is no project.
func TestThePageWithNoAgentAndNoProject(t *testing.T) {
	f := onFixture(t, guidetest.Fresh)
	noLogins(t)
	t.Setenv("NO_COLOR", "1")
	t.Chdir(f.Home)
	var out bytes.Buffer
	startPage(&out)
	wantAll(t, "no agent", out.String(), "    tego setup        install an agent, or try the demonstration (no account needed)\n")
	if strings.Contains(out.String(), "tego claude") {
		t.Errorf("an agent that is not installed is listed:\n%s", &out)
	}
	fakeProgram(t, "claude")
	out.Reset()
	startPage(&out)
	wantAll(t, "the home", out.String(), "In your project's folder:\n    tego claude       Claude Code · you sign in once\n")
	t.Setenv("TEGO_ON_MAC", "1")
	out.Reset()
	startPage(&out)
	wantAll(t, "on a Mac", out.String(), "In Tego's VM:\n    tego claude       Claude Code · you sign in once\n"+
		"    tego setup        copy in a folder of your Mac, and start there\n")
}
