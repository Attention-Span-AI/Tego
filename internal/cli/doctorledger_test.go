// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/whereami"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
)

// TestDoctorSaysWhatNoSweepFinishes: at the CLI, doctor names the ledger
// root, each other host's run count with the machine-id hint, and each ended run no sweep has finished.
func TestDoctorSaysWhatNoSweepFinishes(t *testing.T) {
	prev := whereami.Here // a host's words, wherever the test runs (a CI container included)
	whereami.Here = func() whereami.Kind { return whereami.Host }
	defer func() { whereami.Here = prev }()
	var b bytes.Buffer
	lc := tegoruntime.LedgerCheck{
		Root:       "/l/runs",
		Host:       "0badf00d",
		Foreign:    map[string]int{"deadbeef": 3},
		Unfinished: []string{"r-0badf00d-000000000000c-stuck0"},
	}
	if err := writeLedgerCheck(&b, lc); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"ledger /l/runs:", "3 run(s) minted on host deadbeef, not this one (0badf00d)",
		"machine's id changed", "run r-0badf00d-000000000000c-stuck0 ended", "events --verify r-0badf00d-000000000000c-stuck0"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor's ledger lines lack %q:\n%s", want, out)
		}
	}
}

// TestDoctorNamesLiveRunsWithoutTheRootFloor: with the system root-only floor on, doctor names each running run that
// started without it, says the floor binds only later launches and what to do.
func TestDoctorNamesLiveRunsWithoutTheRootFloor(t *testing.T) {
	var b bytes.Buffer
	lc := tegoruntime.LedgerCheck{Root: "/l/runs", Host: "0badf00d", LiveWithoutFloor: []string{"r-0badf00d-000000000000a-befor0"}}
	if lc.Empty() {
		t.Fatal("a check that lists a live run without the floor is not empty")
	}
	if err := writeLedgerCheck(&b, lc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ledger /l/runs:", "run r-0badf00d-000000000000a-befor0 is running without the root-only approval floor",
		"binds only runs launched after it was set", "tego stop r-0badf00d-000000000000a-befor0"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("doctor's ledger lines lack %q:\n%s", want, b.String())
		}
	}
}

// TestDoctorSaysWhatIsTrueInAContainer (public issue 89): every `docker compose run` is a new container with a host id of
// its own, so in a container doctor does not call the person's earlier run "minted on host X, not this one"; it says another
// container or machine made them, that the ids differ for that reason, and keeps the cure. On a host the words are unchanged.
func TestDoctorSaysWhatIsTrueInAContainer(t *testing.T) {
	lc := tegoruntime.LedgerCheck{Root: "/l/runs", Host: "0badf00d", Foreign: map[string]int{"8d274d4e": 1}}
	say := func(kind whereami.Kind) string {
		prev := whereami.Here
		whereami.Here = func() whereami.Kind { return kind }
		defer func() { whereami.Here = prev }()
		var b bytes.Buffer
		if err := writeLedgerCheck(&b, lc); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if got := say(whereami.Host); !strings.Contains(got, "1 run(s) minted on host 8d274d4e, not this one (0badf00d)") || strings.Contains(got, "container") {
		t.Errorf("on a host the line changed:\n%s", got)
	}
	got := say(whereami.Container)
	for _, want := range []string{"1 run(s) made by another container or machine that used this ledger", "their host id 8d274d4e",
		"this container's is 0badf00d", "no sweep here ends, repairs or kills them", "tego gc removes them past retention",
		"runs of yours from an earlier container"} {
		if !strings.Contains(got, want) {
			t.Errorf("in a container the line lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "minted on host") || strings.Contains(got, "not this one") || strings.Contains(got, "machine's id changed") {
		t.Errorf("in a container the line still reads as another host's run:\n%s", got)
	}
}
