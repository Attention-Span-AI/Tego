// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"errors"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// stubHostFacts sets the source of the host fact for one test.
func stubHostFacts(t *testing.T, sysctl []byte, sysctlErr error) {
	t.Helper()
	prev := hostReadSysctl
	t.Cleanup(func() { hostReadSysctl = prev })
	hostReadSysctl = func() ([]byte, error) { return sysctl, sysctlErr }
}

// TestCoreToolsFactsOneReadingForTheRuleAndTheRecord (ADR 0174 D17): the sysctl is read once, when the run's table is
// compiled, and the words run_start records and the rule's boolean come from that one reading: a read that failed is
// "unreadable" and never protected, a text that is not exactly 0 or 1 (after trimming) is not protected, and what the loop
// reports is what its table holds.
func TestCoreToolsFactsOneReadingForTheRuleAndTheRecord(t *testing.T) {
	boom := errors.New("read failed")
	for _, tc := range []struct {
		name        string
		sysctl      []byte
		sysctlErr   error
		wantLinks   string
		wantProtect bool
	}{
		{"sysctl read fails", nil, boom, record.CoreToolsUnreadable, false},
		{"off, with the newline the file has", []byte("0\n"), nil, record.CoreToolsHardlinks0, false},
		{"on, with the newline", []byte("1\n"), nil, record.CoreToolsHardlinks1, true},
		{"on, without a newline", []byte("1"), nil, record.CoreToolsHardlinks1, true},
		{"another number", []byte("2\n"), nil, record.CoreToolsUnreadable, false},
		{"empty", []byte(""), nil, record.CoreToolsUnreadable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubHostFacts(t, tc.sysctl, tc.sysctlErr)
			c := compile(commandPolicy(t, "deny: rm"))
			if !c.coreRead {
				t.Fatal("a run with a contract and command rules read no host fact")
			}
			if c.core.hardlinks != tc.wantLinks {
				t.Errorf("the table holds %q, want %q", c.core.hardlinks, tc.wantLinks)
			}
			if c.core.hardlinksProtected() != tc.wantProtect {
				t.Errorf("the rule reads protected %v, want %v", c.core.hardlinksProtected(), tc.wantProtect)
			}
			l := &Loop{}
			l.table.Store(c)
			links, read := l.CoreToolsHardlinks()
			if !read || links != tc.wantLinks {
				t.Errorf("the loop reports %q, %v: not what the table holds", links, read)
			}
		})
	}
}

// TestCoreToolsFactsAreNotReadWithoutACommandRuleOrAContract: a run with no command rules, or no contract, reads no fact
// and reports none, so its record carries none.
func TestCoreToolsFactsAreNotReadWithoutACommandRuleOrAContract(t *testing.T) {
	stubHostFacts(t, []byte("1\n"), nil)
	noContract := commandPolicy(t, "deny: rm")
	noContract.Rules.Contract = nil
	for name, pol := range map[string]*Policy{"no contract": noContract, "no command rules": commandPolicy(t)} {
		c := compile(pol)
		l := &Loop{}
		l.table.Store(c)
		if _, read := l.CoreToolsHardlinks(); read || c.coreRead {
			t.Errorf("%s: a fact was read", name)
		}
	}
	if _, read := (&Loop{}).CoreToolsHardlinks(); read {
		t.Errorf("a loop with no table reports a fact")
	}
}
