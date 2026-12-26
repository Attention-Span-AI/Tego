// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/rules"
)

// TestRulesListHoldsALinkedContractOnce: runs that named a rules file through a link to it and runs that named the file
// itself are one row, under the file's own path; an address that names the link's row still opens it.
func TestRulesListHoldsALinkedContractOnce(t *testing.T) {
	t.Parallel()
	f := newRulesFix(t)
	reg := filepath.Join(filepath.Dir(f.proj), "reg")
	if err := os.MkdirAll(reg, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(reg, "bot.yaml")
	if err := os.Symlink(f.source, link); err != nil {
		t.Fatal(err)
	}
	const viaLink = "r-aaaaaaaa-0000000000035-linked"
	f.run(t, viaLink, link, rulesSource, time.Now().Add(-30*time.Minute).UTC().Truncate(time.Millisecond), false,
		`"kind":"run_end","source":"supervisor","reason":"exit","exit_code":0`)
	ref, linkRef := rules.Ref(f.source), rules.Ref(link)
	if ref == linkRef {
		t.Fatal("the two spellings have one ref already")
	}

	_, list := f.get(t, "/rules")
	if strings.Contains(list, `href="/rules?c=`+linkRef+`"`) {
		t.Error("the list holds a row for the link beside the file's own")
	}
	if n := strings.Count(list, `href="/rules?c=`+ref+`"`); n != 1 {
		t.Errorf("the list holds %d rows for the file, want 1", n)
	}

	code, page := f.get(t, "/rules?c="+ref)
	for _, want := range []string{"This file is also recorded as " + link, viaLink} {
		if code != http.StatusOK || !strings.Contains(page, want) {
			t.Errorf("the file's page (%d) lacks %q", code, want)
		}
	}

	w := do(f.s, "GET", "/rules?c="+linkRef, "127.0.0.1:8484", f.c)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/rules?c="+ref {
		t.Errorf("an address that names the link's row answered %d to %q, want 303 to the file's", w.Code, w.Header().Get("Location"))
	}
}
