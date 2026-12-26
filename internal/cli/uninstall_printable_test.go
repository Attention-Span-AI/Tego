// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// Names read from disk reach the terminal only through the printable filter.
func TestUninstallPrintsNamesFromDiskAsEscapes(t *testing.T) {
	hostile := "a\x1b]0;pwned\x07\nforged line"
	r := newRig(t)
	rigList(r, rigSample(r), createdThing{Kind: createdProject, Path: r.path("proj/.tego")})
	write(t, r.path("tego-sample/"+hostile), "x")
	write(t, r.path("proj/.tego/agents/"+hostile+".yaml"), "x")
	write(t, r.path("tego-sample/src/app.js"), "changed\n")
	write(t, r.path("tego-sample/tests/"+hostile+"-changed"), "x")
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%q", code, r.out)
	}
	out := r.out.String()
	for _, bad := range []string{"\x1b", "\x07", "\nforged line"} {
		if strings.Contains(out, bad) {
			t.Errorf("a raw %q from a name on disk reached the screen:\n%q", bad, out)
		}
	}
	if !strings.Contains(out, `a\x1b]0;pwned\a\nforged line`) {
		t.Errorf("the name is not shown as an escaped one:\n%s", out)
	}
	// the question about a changed file prints names too
	r2 := newRig(t)
	rigList(r2, rigSample(r2))
	write(t, r2.path("tego-sample/src/"+hostile), "x")
	th := rigSample(r2)
	th.Files["src/"+hostile] = sha256Hex([]byte("original"))
	rigList(r2, th)
	r2.env.everything, r2.env.yes, r2.env.interactive = true, false, true
	r2.run("y\nn\nn\nn\nn\n")
	if o := r2.out.String(); strings.Contains(o, "\x1b") || strings.Contains(o, "\x07") || strings.Contains(o, "\nforged line") {
		t.Errorf("a raw control character reached the question:\n%q", o)
	}
}
