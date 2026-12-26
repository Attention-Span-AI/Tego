// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"flag"
	"io"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// What run_start records of tego run's options is what a restart line repeats. A new flag of tego run fails here until
// it is recorded or named as left out.
func TestStartOptionsRecordEveryFlagButTheStatusFile(t *testing.T) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cmdRun().Flags(fs)
	var flags []string
	fs.VisitAll(func(f *flag.Flag) { flags = append(flags, f.Name) })
	// "v" is --verbose's short form; "status-file" is left out.
	known := []string{"no-summary", "observe", "offline", "record", "service", "status-file", "tier", "v", "verbose"}
	if !slices.Equal(flags, known) {
		t.Fatalf("tego run's flags are %q: record a new one in startOptions or name it as left out", flags)
	}

	all := runOptions{tier: "cgroup", record: "summary", observe: true, offline: true, verbose: true, noSummary: true,
		service: true, statusFile: "/run/x/status"}
	got := startOptions(all)
	want := []string{"--tier=cgroup", "--record=summary", "--observe", "--offline", "--verbose", "--no-summary", "--service"}
	if got == nil || !slices.Equal(*got, want) {
		t.Fatalf("startOptions = %v, want %q", got, want)
	}
	p := record.RunStartPayload{RecordMinor: record.MinorAskResolverPath, StartOptions: got}
	if err := p.ValidateFields(); err != nil {
		t.Errorf("run_start refuses them: %v", err)
	}
	if got := startOptions(runOptions{}); got == nil || len(*got) != 0 {
		t.Errorf("a run given no option records %v, want an empty list", got)
	}
	if got := startOptions(runOptions{cmd: "tego watch", observe: true}); got != nil {
		t.Errorf("a watch records %q, want nothing", *got)
	}
}
