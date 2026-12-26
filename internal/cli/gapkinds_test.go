// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestStatusAndDriftSayWhatKindOfGap: "1 gap in the record" in the "in words" line left a person to read the gap lines
// above it. A "gap kinds" line follows it in the run closing line's words (gaps.KindsWords), for a run with a gap that lost
// actions or model traffic; a live change is no gap, so a run with only those has none. The JSON is as it was.
func TestStatusAndDriftSayWhatKindOfGap(t *testing.T) {
	root := gcRoot(t)
	onlyLive := liveChangesRun(t, root, false)
	both := liveChangesRun(t, root, true)
	const nossl = "a program whose TLS library capture could not find (no-openssl)"

	_, out, errs := run(t, "status", both)
	if !strings.Contains(out, "\ngap kinds: "+nossl+"\n") {
		t.Errorf("status of one run:\n%s\n%s\nwant a gap kinds line: %s", out, errs, nossl)
	}
	_, out, _ = run(t, "status", onlyLive)
	if strings.Contains(out, "gap kinds") {
		t.Errorf("a run with only live changes has gap kinds:\n%s", out)
	}
	_, out, _ = run(t, "status", "--all")
	if !strings.Contains(out, "\ngap kinds "+both+": "+nossl+"\n") || strings.Contains(out, "gap kinds "+onlyLive) {
		t.Errorf("status --all:\n%s\nwant gap kinds for %s only", out, both)
	}
	_, out, _ = run(t, "status", both, "--json")
	if strings.Contains(out, "TLS library") || strings.Contains(out, "gap kinds") {
		t.Errorf("status --json carries the kinds: %s", out)
	}

	_, out, errs = run(t, "drift", filepath.Join(root, both))
	if !strings.Contains(out, "\ngap kinds: "+nossl+"\n") {
		t.Errorf("drift:\n%s\n%s\nwant a gap kinds line: %s", out, errs, nossl)
	}
	dir := fixtureRun(t)
	code, out, errs := run(t, "drift", dir)
	if code != identity.ExitOK && code != identity.ExitFinding {
		t.Fatalf("drift: exit %d: %s", code, errs)
	}
	const want = "\ngap kinds: events lost, the pipeline fell behind (channel-full); " + nossl + "\n"
	if !strings.Contains(out, want) {
		t.Errorf("drift of the fixture:\n%s\nwant %q", out, want)
	}
	_, out, _ = run(t, "drift", dir, "--json")
	if strings.Contains(out, "TLS library") || strings.Contains(out, "gap kinds") {
		t.Errorf("drift --json carries the kinds: %s", out)
	}
}
