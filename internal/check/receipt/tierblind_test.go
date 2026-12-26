// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/gaps"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestTierBlindSpotIsWordedApartAndStaysAGap: public issue 97. The gap line an unprivileged tier writes for the reads it
// does not list is still a coverage gap (code, level, field and coverage.complete are as they were), carries a class and the
// tier's one sentence, and the text receipt says it without a level. A real loss keeps its words and comes first.
func TestTierBlindSpotIsWordedApartAndStaysAGap(t *testing.T) {
	blind := line{kind: record.KindGap, at: time.Second, payload: record.GapPayload{What: record.GapRecord, Why: record.GapUnprivilegedTier}}
	loss := line{kind: record.KindGap, at: time.Second, payload: record.GapPayload{What: record.GapRecord, Why: "channel-full", Count: 12}}
	const lossWords = "1 gap in the record (counts are a minimum, 12 events lost)"
	for _, c := range []struct {
		name       string
		lines      []line
		want       []string // field/code/class: why
		decl, loss bool     // which of the two the text receipt says
	}{
		{"only the declared class", []line{start("off", true), blind, end(time.Second, 0)},
			[]string{"record/missed-actions/declared-tier-limit: " + record.UnprivilegedTierWords}, true, false},
		{"only a real loss", []line{start("off", true), loss, end(time.Second, 0)},
			[]string{"record/missed-actions/: " + lossWords}, false, true},
		{"both: the loss first", []line{start("off", true), blind, loss, end(time.Second, 0)},
			[]string{"record/missed-actions/: " + lossWords, "record/missed-actions/declared-tier-limit: " + record.UnprivilegedTierWords}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := compute(t, c.lines, Options{})
			var got []string
			for _, g := range rc.Coverage.Gaps {
				if g.Field != "record" {
					continue
				}
				got = append(got, g.Field+"/"+g.Code+"/"+g.Class+": "+g.Why)
				if g.Level != receiptspec.LevelPartial {
					t.Errorf("the level of %s is %q: it stays partial for a reader of the JSON", g.Code, g.Level)
				}
			}
			if !equalStrs(got, c.want) {
				t.Errorf("record gaps\n got %q\nwant %q", got, c.want)
			}
			if rc.Coverage.Complete {
				t.Errorf("coverage is complete: a gap line the tier writes is still a gap for every verifier")
			}
			var b bytes.Buffer
			if err := rc.Text(&b); err != nil {
				t.Fatal(err)
			}
			text := b.String()
			if got := strings.Contains(text, "  record: "+record.UnprivilegedTierWords+"."); got != c.decl {
				t.Errorf("the text receipt says the declared class: %v, want %v:\n%s", got, c.decl, text)
			}
			if got := strings.Contains(text, "  record (partial): "+lossWords); got != c.loss {
				t.Errorf("the text receipt says the loss: %v, want %v:\n%s", got, c.loss, text)
			}
			if strings.Contains(text, "record (partial): "+record.UnprivilegedTierWords) {
				t.Errorf("the declared class carries a level in the text:\n%s", text)
			}
			if c.decl && c.loss && strings.Index(text, lossWords) > strings.Index(text, record.UnprivilegedTierWords) {
				t.Errorf("the tier's words come before the loss:\n%s", text)
			}
		})
	}
}

// TestTheClassNamesAgree: the receipt's class, the status views' class and the gaps package's class are one string.
func TestTheClassNamesAgree(t *testing.T) {
	if receiptspec.ClassDeclaredTierLimit != gaps.TierBlindClass {
		t.Errorf("%q and %q", receiptspec.ClassDeclaredTierLimit, gaps.TierBlindClass)
	}
	if receiptspec.ClassWords(receiptspec.ClassDeclaredTierLimit) == "" || receiptspec.ClassWords("another") != "" {
		t.Errorf("ClassWords: %q for the class, %q for another", receiptspec.ClassWords(receiptspec.ClassDeclaredTierLimit), receiptspec.ClassWords("another"))
	}
}

// startWithTier is start() at the tier given.
func startWithTier(tier string) line {
	l := start("off", true)
	p := l.payload.(record.RunStartPayload)
	p.Tier = tier
	l.payload = p
	return l
}

// TestOnlyTheLineTegoWritesIsTheDeclaredClassInTheReceipt: the same what and why with a count of lost events, with a binary
// or at a root tier is a loss, in today's strict words and with no class; at an observe run the line is the class and says a
// read the rules would refuse.
func TestOnlyTheLineTegoWritesIsTheDeclaredClassInTheReceipt(t *testing.T) {
	gapLine := func(p record.GapPayload) line { return line{kind: record.KindGap, at: time.Second, payload: p} }
	const what, why = record.GapRecord, record.GapUnprivilegedTier
	for _, c := range []struct {
		name  string
		tier  string
		p     record.GapPayload
		class string
		why   string
	}{
		{"a count", "landlock", record.GapPayload{What: what, Why: why, Count: 5}, "", "1 gap in the record (counts are a minimum, 5 events lost)"},
		{"a binary", "landlock", record.GapPayload{What: what, Why: why, Binary: "/usr/bin/curl"}, "", "1 gap in the record (counts are a minimum)"},
		{"a root tier", "cgroup", record.GapPayload{What: what, Why: why}, "", "1 gap in the record (counts are a minimum)"},
		{"the line, at landlock", "landlock", record.GapPayload{What: what, Why: why}, receiptspec.ClassDeclaredTierLimit, record.UnprivilegedTierWords},
		{"the line, in an observe run", "observe", record.GapPayload{What: what, Why: why}, receiptspec.ClassDeclaredTierLimit, record.UnprivilegedTierObserveWords},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := compute(t, []line{startWithTier(c.tier), gapLine(c.p), end(time.Second, 0)}, Options{})
			var got []string
			for _, g := range rc.Coverage.Gaps {
				if g.Field == "record" {
					got = append(got, g.Class+"|"+g.Why)
				}
			}
			if want := []string{c.class + "|" + c.why}; !equalStrs(got, want) {
				t.Errorf("record coverage %q, want %q", got, want)
			}
		})
	}
}

// NixOS row, round twelve (A4/A5): at the first tier with the default record level a refused read of a built-in place leaves
// no line, so the note "a built-in row" never shows. The record holds no count of such reads (the kernel refuses inside the
// open and nothing is told), so the receipt and the closing summary name the built-in places in force, from run_start, and say
// a read of one is refused and not listed. They state protection and never a number of refusals.
func TestTierBlindSpotNamesTheBuiltInPlacesInForce(t *testing.T) {
	blind := line{kind: record.KindGap, at: time.Second, payload: record.GapPayload{What: record.GapRecord, Why: record.GapUnprivilegedTier}}
	withRows := func(tier string, rows ...string) line {
		l := startWithTier(tier)
		p := l.payload.(record.RunStartPayload)
		p.BuiltInRows = rows
		l.payload = p
		return l
	}
	places := func(rc *Receipt) string {
		for _, g := range rc.Coverage.Gaps {
			if g.Field == "record" && g.Class == receiptspec.ClassDeclaredTierLimit {
				return g.Why
			}
		}
		return ""
	}
	t.Run("landlock with rows", func(t *testing.T) {
		rc := compute(t, []line{withRows("landlock", "/run/secrets", "/run/keys"), blind, end(time.Second, 0)}, Options{})
		want := record.UnprivilegedTierWords + "; built-in protected places in force here: /run/secrets, /run/keys; " +
			"a read of one is refused by the kernel and is not listed at this record level (--record full lists every read)"
		if got := places(rc); got != want {
			t.Fatalf("why\n got %q\nwant %q", got, want)
		}
		var b bytes.Buffer
		if err := rc.Text(&b); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "  record: "+want+".") {
			t.Errorf("the text receipt lacks the places:\n%s", b.String())
		}
		if strings.Contains(places(rc), "refused 1") || strings.ContainsAny(strings.TrimPrefix(places(rc), record.UnprivilegedTierWords), "0123456789") {
			t.Errorf("the places sentence holds a number, which would be a refusal count the record does not have: %q", places(rc))
		}
	})
	t.Run("more than six", func(t *testing.T) {
		rows := []string{"/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h"}
		if got := places(compute(t, []line{withRows("landlock", rows...), blind, end(time.Second, 0)}, Options{})); !strings.Contains(got, "/a, /b, /c, /d, /e, /f and 2 more;") {
			t.Errorf("long list: %q", got)
		}
	})
	t.Run("no rows, or an observe run, say what they said", func(t *testing.T) {
		if got := places(compute(t, []line{withRows("landlock"), blind, end(time.Second, 0)}, Options{})); got != record.UnprivilegedTierWords {
			t.Errorf("no rows: %q", got)
		}
		if got := places(compute(t, []line{withRows("observe", "/run/keys"), blind, end(time.Second, 0)}, Options{})); got != record.UnprivilegedTierObserveWords {
			t.Errorf("observe: %q", got)
		}
	})
}
