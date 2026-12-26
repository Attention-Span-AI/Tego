// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// lookupRun is a run with n refused address probes of a name lookup and, when tried is set, one refused TCP connect.
func lookupRun(t *testing.T, n int, tried bool, what string) *Receipt {
	t.Helper()
	ls := []line{start("off", true)}
	refused := func(p record.NetPayload) {
		ls = append(ls,
			line{kind: record.KindNet, at: time.Second, verdict: record.VerdictRefused, rule: "unmatched", reason: record.ReasonNetNotAllowed, payload: p},
			line{kind: record.KindRefused, at: time.Second, rule: "unmatched", reason: record.ReasonNetNotAllowed,
				payload: record.RefusedPayload{Op: "net", Target: p.Dst, Reason: record.ReasonNetNotAllowed, Rule: "unmatched"}})
	}
	for range n {
		refused(record.NetPayload{Proto: "udp", Dst: "203.0.113.9:0"})
	}
	if tried {
		refused(record.NetPayload{Proto: "tcp", Dst: "203.0.113.9:443", What: what})
	}
	return compute(t, append(ls, end(2*time.Second, 0)), Options{})
}

// TestAddressLookupsAreSaidApartFromTheRefusals: a name lookup's refused address probes sent nothing and are nothing the
// agent tried, so every headline says them after the refusals. The total a script reads keeps them.
func TestAddressLookupsAreSaidApartFromTheRefusals(t *testing.T) {
	for _, tc := range []struct {
		n     int
		tried bool
		text  string
		short string
		sum   string
	}{
		{3, true, "  Tego refused 1 action and 3 address lookups that sent nothing.\n",
			"  Refused 1 action and 3 address lookups that sent nothing.", "1 refused and 3 address lookups that sent nothing"},
		{1, false, "  Tego refused 0 actions and 1 address lookup that sent nothing.\n",
			"  Refused 0 actions and 1 address lookup that sent nothing.", "0 refused and 1 address lookup that sent nothing"},
		{0, true, "  Tego refused 1 action.\n", "  Refused 1 action: ", "1 refused,"},
	} {
		rc := lookupRun(t, tc.n, tc.tried, "")
		want := tc.n
		if tc.tried {
			want++
		}
		if rc.Refusals.Total != want || rc.LookupAttempts() != tc.n {
			t.Errorf("total %d with %d lookups, want %d with %d", rc.Refusals.Total, rc.LookupAttempts(), want, tc.n)
		}
		var text, short bytes.Buffer
		if err := rc.Text(&text); err != nil {
			t.Fatal(err)
		}
		if err := rc.Short(&short); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text.String(), tc.text) {
			t.Errorf("the receipt lacks %q:\n%s", tc.text, text.String())
		}
		if !strings.Contains(short.String(), tc.short) && !strings.Contains(text.String(), tc.short) {
			t.Errorf("the summary lacks %q:\n%s", tc.short, short.String())
		}
		if !strings.Contains(rc.Summary(), tc.sum) {
			t.Errorf("Summary() = %q, want %q in it", rc.Summary(), tc.sum)
		}
	}
}

// TestARefusedAddressOfNoAllowedNameIsExplained: the line's `what` on an IP address reads as an address, with what to do.
func TestARefusedAddressOfNoAllowedNameIsExplained(t *testing.T) {
	const what = "an address Tego's own lookups of api.example.com did not return"
	rc := lookupRun(t, 0, true, what)
	var b bytes.Buffer
	if err := rc.Text(&b); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"That is " + what + ".", "run it again", "allow the service's address range"} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("the receipt lacks %q:\n%s", w, b.String())
		}
	}
	if strings.Contains(b.String(), "That socket is") {
		t.Errorf("an address is called a socket:\n%s", b.String())
	}
}
