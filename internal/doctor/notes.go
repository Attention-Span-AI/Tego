// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"fmt"
	"io"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// notes are what RegisterNote was given.
var notes []func(ctx context.Context, m *config.Machine) []string

// RegisterNote adds lines at the end of the report, apart from the probes: something of a feature that a person should
// put right on this machine. It is called from an init. A note changes no verdict and no exit code.
func RegisterNote(note func(ctx context.Context, m *config.Machine) []string) {
	notes = append(notes, note)
}

func (r *Report) addNotes(ctx context.Context, m *config.Machine) {
	for _, note := range notes {
		r.Notes = append(r.Notes, note(ctx, m)...)
	}
}

func writeNotes(w io.Writer, notes []string) error {
	for _, n := range notes {
		if _, err := fmt.Fprintf(w, "\nnote: %s\n", record.Printable(n)); err != nil {
			return fmt.Errorf("doctor: write note: %w", err)
		}
	}
	return nil
}
