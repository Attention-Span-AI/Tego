// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func TestExtraHostsRetryInField(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	fakeProgram(t, "python3")
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "5\npython3\n1\nc\n2\n3\n0\nhttps://bad.example\napi.github.com, pypi.org\n\n")
	if code != identity.ExitOK {
		t.Fatalf("invalid host aborted guide instead of retrying: %d %s %s", code, out, errs)
	}
	wantAll(t, "host retry", out, "write a host or host:port, not a URL", "✓ Saved these rules as tego-sample")
	wantAll(t, "saved hosts", savedRules(t, guideSample), "api.github.com:443", "pypi.org:443")
}
