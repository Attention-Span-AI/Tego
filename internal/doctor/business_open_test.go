// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Without the hook, as in the open build, the report says nothing about business rules: no line, no JSON field.
func TestReportWithoutBusinessRulesHookSaysNothing(t *testing.T) {
	saved := businessRulesStatusHook
	businessRulesStatusHook = nil
	t.Cleanup(func() { businessRulesStatusHook = saved })
	rep := state(func(*probeState) {}).report(nil, "")
	if rep.BusinessRules != nil {
		t.Fatalf("a status without the hook: %+v", rep.BusinessRules)
	}
	var out bytes.Buffer
	if err := rep.WriteText(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "business") {
		t.Fatalf("the text names business rules:\n%s", out.String())
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "business") {
		t.Fatalf("the JSON names business rules: %s", b)
	}
}
