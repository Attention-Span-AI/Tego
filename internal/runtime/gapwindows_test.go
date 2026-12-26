// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"encoding/json"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestGapEventCarriesTheWindowsASourceReports (public issue 65): the gap line of the records the kernel record lost says
// when, as the source reported it, and a gap of any other source carries no windows key.
func TestGapEventCarriesTheWindowsASourceReports(t *testing.T) {
	ws := []record.LostWindow{{FromMonoNS: 10, ToMonoNS: 20, Count: 3}, {FromMonoNS: 90, Count: 1}}
	ev := gapEvent(source.Gap{What: record.GapRecord, Why: record.DecisionLostRingbufFull, Count: 4, Windows: &ws})
	if ev == nil {
		t.Fatal("no gap line")
	}
	var p record.GapPayload
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.LostWindows == nil || len(*p.LostWindows) != 2 || (*p.LostWindows)[0] != ws[0] || (*p.LostWindows)[1] != ws[1] || p.Count != 4 {
		t.Fatalf("the gap line's windows are %+v (count %d), want %+v", p.LostWindows, p.Count, ws)
	}
	plain := gapEvent(source.Gap{What: record.GapRecord, Why: "dropped", Count: 4})
	var raw map[string]any
	if err := json.Unmarshal(plain.Payload, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["lost_windows"]; ok {
		t.Fatalf("a gap with no windows carries the key: %s", plain.Payload)
	}
}
