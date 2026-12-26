// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// Third pass: what the accessibility tester listed (focus after an answer, a pause for live updates, the Logs rows,
// the names and announcements of requests). The harness here lets a browser test answer a request for real: the
// control service that would carry the answer to the run is replaced by one that writes the answer line the run would.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
)

// answerByWritingTheLine replaces answerAsk, for the test, by a function that appends the answer line a live run
// writes to its ledger, so the request leaves the dashboard's pending list as it does after a real answer.
func answerByWritingTheLine(t *testing.T, root string) {
	t.Helper()
	old := answerAsk
	t.Cleanup(func() { answerAsk = old })
	answerAsk = func(_ context.Context, _, run, id string, approve, always bool) (runact.Answered, error) {
		b, err := os.ReadFile(filepath.Join(root, run, "events.jsonl"))
		if err != nil {
			return runact.Answered{}, err
		}
		n := bytes.Count(b, []byte("\n"))
		appendLine(t, root, run, line(run, "operator", n, time.Now(), "answer", fmt.Sprintf(`"ask_id":%q,"approved":%t,"by":"uid:1000 pid:9"`, id, approve)))
		d := askproto.Decision{AskID: id, Approved: approve}
		return runact.Answered{Run: run, Decision: d, Word: runact.AnswerWord(d, always)}, nil
	}
}

// phoneLessTwoShort serves two live runs with one short request each (ask-7, then ask-B), and answers by writing.
func phoneLessTwoShort(t *testing.T) *phoneLess {
	t.Helper()
	root := twoRequestFixture(t)
	answerByWritingTheLine(t, root)
	return newPhoneLessRoot(t, Config{}, root)
}
