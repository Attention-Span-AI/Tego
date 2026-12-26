// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const coversRun = "r-aaaaaaaa-0000000000014-covers"

// coversFixture is a live run in which a person let the program remove one file, which it then wrote anew on the same
// answer, and is asked about the removal of target. covers says that both questions cover the create.
func coversFixture(t *testing.T, covers bool, target string) string {
	t.Helper()
	root := t.TempDir()
	at := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	asked := ""
	if covers {
		asked = `,"covers_create":true`
	}
	done := `"ask_id":"q-done","ask_rule":"fs.ask[/p/held/]","op":"unlink","target":"/p/held/old.txt"`
	made := `"verdict":"allow","rule":"fs.ask[/p/held/]","authority":"human","ask_id":"q-done","path":"/p/held/old.txt","operation_completed":true`
	lines := []string{
		line(coversRun, "writer", 0, at, "run_start", `"tier":"landlock","command":["sh"],"cwd":"/p","record_minor":43`),
		line(coversRun, "writer", 1, at.Add(time.Second), "ask", done+`,"hold":"mutation"`+asked),
		line(coversRun, "writer", 2, at.Add(2*time.Second), "answer", done+`,"approved":true,"by":"uid:1000 pid:77","after_s":1`),
		line(coversRun, "writer", 3, at.Add(3*time.Second), "fs", made+`,"op":"unlink","syscall_ret":0`),
		line(coversRun, "writer", 4, at.Add(4*time.Second), "fs", made+`,"op":"open","flags":193,"fd_delivered":true,"syscall_ret":3`),
		line(coversRun, "writer", 5, at.Add(5*time.Second), "ask", `"ask_id":"q-wait","ask_rule":"fs.ask[/p/held/]","hold":"mutation","op":"unlink","target":"`+target+`"`+asked),
	}
	if err := os.MkdirAll(filepath.Join(root, coversRun), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, coversRun, "events.jsonl"), []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	markLive(t, root, coversRun)
	return root
}

// TestEveryPlaceThatShowsTheQuestionSaysWhatAYesCovers: a question whose yes also covers the create says so, whole, on every
// page that shows it, and in the banners' accessible names; a question that does not cover it says nothing of it anywhere.
func TestEveryPlaceThatShowsTheQuestionSaysWhatAYesCovers(t *testing.T) {
	sentence := record.CoversCreateWords(record.FSUnlink, true)
	shown := `<span class="req-covers">` + sentence + `</span>`
	short, long := "/p/held/config", "/p/held/"+strings.Repeat("a-folder-with-a-long-name/", 8)+"config"
	for _, tc := range []struct {
		covers bool
		target string
		row    int // how often the queue's row says it: a long request has one form for a phone and one for wider screens
	}{{true, short, 1}, {true, long, 2}, {false, short, 0}, {false, long, 0}} {
		s := newServer(t, coversFixture(t, tc.covers, tc.target))
		c := login(t, s)
		for path, want := range map[string]int{
			"/":                               1, // Overview's banner
			"/runs":                           1, // the banner of every other page
			"/runs/" + coversRun:              1,
			"/approvals":                      tc.row + 1, // the queue's row, and the request's card
			approvalURL(coversRun, "q-wait"):  tc.row + 1,
			"/runs/" + coversRun + "/receipt": 2, // the banner, and the question that was answered yes
			"/runs/" + coversRun + "/lines/1": 2, // the banner, and the question
			"/runs/" + coversRun + "/lines/3": 2, // ... the removal
			"/runs/" + coversRun + "/lines/4": 2, // ... the create it covered
			"/runs/" + coversRun + "/lines/5": 2, // ... the question that waits
		} {
			page := getRaw(t, s, c, path)
			if !tc.covers {
				if strings.Contains(page, sentence) || strings.Contains(page, "covers_create") {
					t.Errorf("%s speaks of a create that the question does not cover", path)
				}
				continue
			}
			if got := strings.Count(page, shown); got != want {
				t.Errorf("%s shows the sentence %d times, want %d", path, got, want)
			}
			if path == "/" || path == "/runs" {
				if name := `aria-label="writer wants to delete ` + tc.target + `. ` + sentence + `"`; !strings.Contains(page, name) {
					t.Errorf("%s: no phone sentence is named %s", path, name)
				}
			}
		}
	}
}

// TestACoveringRequestOffersItsAnswersWhereItsSentenceStands: the sentence does not fit a phone's banner, which offers Review
// request in place of the answers; at every other width, and in the queue on Approvals, the answers stand beside it.
func TestACoveringRequestOffersItsAnswersWhereItsSentenceStands(t *testing.T) {
	for _, covers := range []bool{true, false} {
		a := ledgerview.Ask{Agent: "writer", Op: record.FSUnlink, Hold: "mutation", Target: "/p/held/config", CoversCreate: covers}
		v := requestOf(a, nil)
		if v.Band.Long != covers || v.Phone.Long || v.Wide.Long || !v.Quick() {
			t.Fatalf("covers %v: band %v phone %v wide %v", covers, v.Band.Long, v.Phone.Long, v.Wide.Long)
		}
		s := newServer(t, coversFixture(t, covers, a.Target))
		c := login(t, s)
		for _, path := range []string{"/", "/runs"} {
			page := getRaw(t, s, c, path)
			answers, review := `<form class="ab-act"`, 0
			if covers {
				answers, review = `<form class="ab-act desktop-only"`, 1
			}
			if strings.Count(page, answers) != 1 || strings.Count(page, `<p class="ab-review phone-only">`) != review {
				t.Errorf("covers %v, %s: want one %s and %d phone reviews", covers, path, answers, review)
			}
		}
		if page := getRaw(t, s, c, "/approvals"); strings.Count(page, `<form class="ab-act ap-row-act"`) != 1 {
			t.Errorf("covers %v: the queue's row has no answers", covers)
		}
	}
}

func TestAStandingAnswerSaysWhatItCovers(t *testing.T) {
	pages, err := parsePages()
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{record.FSUnlink, record.FSRename} {
		items := []askproto.StandingItem{
			{AskID: "q-" + strings.Repeat("a", 32), Kind: askproto.StandingAnswer, Approved: true, Op: op, Target: "/p/held/a", CoversCreate: true},
			{AskID: "q-" + strings.Repeat("b", 32), Kind: askproto.StandingAnswer, Approved: true, Op: op, Target: "/p/held/link"},
		}
		var b bytes.Buffer
		data := approvalsData{Standing: []standingRun{{Run: coversRun, Rows: standingRowsOf(items)}}}
		if err := pages["approvals"].ExecuteTemplate(&b, "content", page{L: map[string]*liveRegion{}, Data: data}); err != nil {
			t.Fatal(err)
		}
		if sentence := fmt.Sprintf(`/p/held/a<span class="req-covers">%s</span>`, record.CoversCreateWords(op, true)); strings.Count(b.String(), "req-covers") != 1 || !strings.Contains(b.String(), sentence) {
			t.Errorf("%s: want one row that ends with %s", op, sentence)
		}
	}
}
