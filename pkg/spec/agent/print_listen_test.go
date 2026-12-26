// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"strings"
	"testing"
)

// listenTable is the rule table of a contract whose net: section declares listen, printed.
func listenTable(t *testing.T, n *NetSection) string {
	t.Helper()
	c := &Contract{Net: n}
	listen, _, _, err := CompileListenerControl(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := PrintRuleTable(&b, &RuleTable{Contract: c, Listen: listen}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestRuleTablePrintsListeners: the table printed the net.allow entries and nothing about net.listen, so a person
// could not see which ports a run may listen on. A declared list is printed after the destinations, a row for each
// entry in the destinations' columns; an explicit empty list, which refuses every new bind, prints its heading with
// no row; a contract that declares no list prints nothing more than before.
func TestRuleTablePrintsListeners(t *testing.T) {
	got := listenTable(t, &NetSection{Listen: []string{"tcp://127.0.0.1:3118", "udp://[::1]:0", "unix:@agent", "unix:/run/agent.sock"}})
	want := []string{
		"listen    4 entries",
		"  RULE                              PROTO  TARGET           ADDRESSES  TTL  VERDICT",
		"  net.listen[tcp://127.0.0.1:3118]  tcp    127.0.0.1:3118   static     -    allow",
		"  net.listen[udp://[::1]:0]         udp    [::1]:0          static     -    allow",
		"  net.listen[unix:@agent]           unix   @agent           -          -    allow",
		"  net.listen[unix:/run/agent.sock]  unix   /run/agent.sock  -          -    allow",
	}
	_, after, found := strings.Cut(got, "\nlisten ")
	if !found {
		t.Fatalf("the table has no listen part:\n%s", got)
	}
	lines := strings.Split("listen "+after, "\n")
	for i, w := range want {
		if i >= len(lines) || lines[i] != w {
			t.Fatalf("the listen part differs at line %d:\n%s\nwant\n%s", i, "listen "+after, strings.Join(want, "\n"))
		}
	}
	if net, listen := strings.Index(got, "\nnet "), strings.Index(got, "\nlisten "); net < 0 || listen < net {
		t.Errorf("the listeners are not printed after the destinations:\n%s", got)
	}
	if got := listenTable(t, &NetSection{Listen: []string{}}); !strings.Contains(got, "\nlisten    0 entries\n") {
		t.Errorf("an explicit empty list, which refuses every new bind, is not shown:\n%s", got)
	}
	if got := listenTable(t, &NetSection{}); strings.Contains(got, "\nlisten ") {
		t.Errorf("a contract that declares no listener list prints a listen part:\n%s", got)
	}
}
