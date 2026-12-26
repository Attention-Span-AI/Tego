// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const modelRequestRun = "r-aaaaaaaa-0000000000008-modelx"

// TestAnApprovedModelRequestOffersNoRuleLinkToItsRequestLine: a record of revision 43 joins the ask of an approved model request
// to its ssl_request line, and no rule is made from a request line yet (rule.TargetOf). The ask's page says so in words,
// without "Make the rule from line #N" (which sent a person to a line that could not make one), and the request line's page
// says why no rule is made, offers no allow, ask or confirm form, and writes nothing.
func TestAnApprovedModelRequestOffersNoRuleLinkToItsRequestLine(t *testing.T) {
	t.Parallel()
	root, contract, proj := askFixture(t)
	writeLines(t, root, modelRequestRun, []*record.Event{
		ledgertest.Event(t, record.KindRunStart, record.RunStartPayload{Tier: "landlock", Capture: "off", RecordMinor: record.MinorAskResolverPath,
			ContractHash: strings.Repeat("0", 64), Command: []string{"sh"}, Cwd: proj, Kernel: "6", StopGrace: "1s",
			ContractSource: &record.ContractSource{Path: contract}}),
		ledgertest.Event(t, record.KindAsk, map[string]any{"ask_id": "q-model", "hold": "request", "op": "http_request",
			"target": "api.example:443 POST /v1/messages", "ask_rule": "net.ask[api.example:443]"}, func(e *record.Event) { e.Source = record.SourceForwarder }),
		ledgertest.Event(t, record.KindAnswer, map[string]any{"ask_id": "q-model", "approved": true, "by": "uid:1000 pid:77", "after_s": 1,
			"op": "http_request", "target": "api.example:443 POST /v1/messages", "ask_rule": "net.ask[api.example:443]"}, func(e *record.Event) { e.Source = record.SourceForwarder }),
		ledgertest.Event(t, record.KindSSLRequest, map[string]any{"ask_id": "q-model", "endpoint": "anthropic", "host": "api.example", "method": "POST",
			"path": "/v1/messages", "size": 1}, func(e *record.Event) { e.Source = record.SourceForwarder; e.Attr = nil }),
	})
	s := newServer(t, root)
	s.cfg.Rules = &rules.Service{Ledger: root, Now: s.cfg.Now}
	c := login(t, s)
	askPage := do(s, "GET", "/runs/"+modelRequestRun+"/lines/1", "127.0.0.1:8484", c).Body.String()
	mustContain(t, "the ask's page", askPage, "The request went on as line #3", "not made from the dashboard yet")
	if strings.Contains(askPage, "Make the rule from line #") {
		t.Errorf("the ask page sends a person to a line that makes no rule:\n%s", askPage)
	}
	for _, q := range []string{"", "?a=allow", "?a=ask"} {
		page := do(s, "GET", "/runs/"+modelRequestRun+"/lines/3"+q, "127.0.0.1:8484", c).Body.String()
		mustContain(t, "the request line's page"+q, page, "a model request&#39;s rule is not made from its request line yet")
		for _, bad := range []string{`id="act-confirm"`, "Confirm: write the contract", "Allow next time"} {
			if strings.Contains(page, bad) {
				t.Errorf("the request line's page%s offers %q", q, bad)
			}
		}
	}
	if b, _ := os.ReadFile(contract); string(b) != askContract {
		t.Errorf("the contract changed:\n%s", b)
	}
}

// TestAPageOfADatagramOnOneApprovalDoesNotGrowWithTheDatagrams: one remembered approval lets a socket send any number of
// datagrams, each line naming the ask. The ask's page and the page of the last datagram list the first two lines and count the
// rest, so 1,000 datagrams make a page about the size 100 do.
func TestAPageOfADatagramOnOneApprovalDoesNotGrowWithTheDatagrams(t *testing.T) {
	t.Parallel()
	sizes := map[int][2]int{}
	for _, n := range []int{100, 1000} {
		root, contract, proj := askFixture(t)
		run := "r-aaaaaaaa-000000000000" + map[int]string{100: "9", 1000: "a"}[n] + "-udpxxx"
		evs := []*record.Event{
			ledgertest.Event(t, record.KindRunStart, record.RunStartPayload{Tier: "landlock", Capture: "off", RecordMinor: record.MinorAskResolverPath,
				ContractHash: strings.Repeat("0", 64), Command: []string{"sh"}, Cwd: proj, Kernel: "6", StopGrace: "1s",
				ContractSource: &record.ContractSource{Path: contract}}),
			ledgertest.Event(t, record.KindAsk, map[string]any{"ask_id": "q-udp", "hold": "connect", "op": "send", "target": "udp://192.0.2.1:53",
				"ask_rule": "net.ask[udp://192.0.2.1:53]"}, func(e *record.Event) { e.Source = record.SourceSupervisor }),
			ledgertest.Event(t, record.KindAnswer, map[string]any{"ask_id": "q-udp", "approved": true, "by": "uid:1000 pid:77", "after_s": 1, "op": "send",
				"target": "udp://192.0.2.1:53", "ask_rule": "net.ask[udp://192.0.2.1:53]"}, func(e *record.Event) { e.Source = record.SourceSupervisor }),
		}
		for range n {
			evs = append(evs, ledgertest.Event(t, record.KindNet, map[string]any{"op": "send", "proto": "udp", "dst": "192.0.2.1:53", "ask_id": "q-udp"},
				func(e *record.Event) {
					e.Source, e.Rule, e.Verdict, e.Authority = record.SourceSeccomp, "net.ask[udp://192.0.2.1:53]", record.VerdictAllow, record.AuthorityHuman
					e.Attr = &record.Attribution{Confidence: "unattributed", Method: "none"}
				}))
		}
		writeLines(t, root, run, evs)
		s := newServer(t, root)
		c := login(t, s)
		last := len(evs) - 1
		askPage := do(s, "GET", "/runs/"+run+"/lines/1", "127.0.0.1:8484", c).Body.String()
		linePage := do(s, "GET", "/runs/"+run+"/lines/"+strconv.Itoa(last), "127.0.0.1:8484", c).Body.String()
		mustContain(t, "the ask's page", askPage, "and "+strconv.Itoa(n-2)+" other lines on this approval")
		mustContain(t, "the last datagram's page", linePage, "and "+strconv.Itoa(n-2)+" other lines on this approval")
		sizes[n] = [2]int{len(askPage), len(linePage)}
	}
	for i, what := range []string{"the ask's page", "the datagram's page"} {
		if grow := sizes[1000][i] - sizes[100][i]; grow > 2048 {
			t.Errorf("%s grew by %d bytes from 100 to 1000 datagrams", what, grow)
		}
	}
}
