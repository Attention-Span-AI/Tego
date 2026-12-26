// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"strings"
	"testing"
)

const reservedKeyContract = `version: 0
name: t
command: [python]
mcp:
  - name: square
    command: [worker]
    business_rules:
      version: 2
      anything: [1, 2]
      at: {all: true}
`

// withoutBusinessRules empties the hook for the test, as in the open build, and puts it back after. A test that uses
// it does not run in parallel.
func withoutBusinessRules(t *testing.T) {
	t.Helper()
	layer, node, sentence := businessRulesFilled, *businessRulesNode, BusinessRulesUnavailable
	businessRulesFilled, *businessRulesNode, BusinessRulesUnavailable = nil, *openBusinessRulesNode(), openBusinessRulesUnavailable
	t.Cleanup(func() { businessRulesFilled, *businessRulesNode, BusinessRulesUnavailable = layer, node, sentence })
}

// The key is reserved: a contract may name it with any content, nothing inside is checked, and compiling warns with the
// open refusal sentence.
func TestReservedBusinessRulesKeyCompilesAndWarns(t *testing.T) {
	withoutBusinessRules(t)
	f := newFixture(t)
	c := f.load(reservedKeyContract)
	rt, ds := f.compile(c)
	if !rt.BusinessRulesConfigured() {
		t.Fatal("the compiled table lost the key")
	}
	if !strings.Contains(BusinessRulesUnavailable, "not part of this build of Tego") {
		t.Fatalf("the refusal sentence is not the open one: %q", BusinessRulesUnavailable)
	}
	warned := false
	for _, d := range ds {
		warned = warned || d.Severity == "warning" && d.Message == BusinessRulesUnavailable
	}
	if !warned {
		t.Fatalf("no warning that the build refuses the key:\n%s", render(ds))
	}
}

// The canonical form keeps the key, so a reloaded contract still names it and hashes the same.
func TestReservedBusinessRulesKeySurvivesTheCanonicalForm(t *testing.T) {
	withoutBusinessRules(t)
	f := newFixture(t)
	c := f.load(reservedKeyContract)
	rt, _ := f.compile(c)
	canonical, err := c.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	again, ds, err := LoadBytes(c.file, canonical, nil)
	if err != nil {
		t.Fatalf("canonical reload: %v\n%s", err, render(ds))
	}
	if again.MCP[0].BusinessRules == nil {
		t.Fatal("the reloaded contract lost the key")
	}
	if hash, err := again.Hash(); err != nil || hash != rt.Hash {
		t.Fatalf("canonical round trip changed the hash: %x vs %x (%v)", hash, rt.Hash, err)
	}
}

// An empty value is an error, not a way to switch the key off.
func TestReservedBusinessRulesKeyRefusesNull(t *testing.T) {
	withoutBusinessRules(t)
	f := newFixture(t)
	empty := strings.Replace(reservedKeyContract, "      version: 2\n      anything: [1, 2]\n      at: {all: true}\n", "", 1)
	_, ds, err := LoadBytes(filepath.Join(f.project, "agent.yaml"), []byte(empty), f.profiles())
	if err == nil || !strings.Contains(render(ds), "cannot be disabled by null") {
		t.Fatalf("an empty business_rules was accepted: %v\n%s", err, render(ds))
	}
}
