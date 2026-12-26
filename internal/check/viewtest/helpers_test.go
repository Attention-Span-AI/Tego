// SPDX-License-Identifier: AGPL-3.0-only

package viewtest

import (
	"github.com/attention-span-ai/tego/internal/check/drift"
	"github.com/attention-span-ai/tego/internal/check/gaps"
	"github.com/attention-span-ai/tego/internal/check/learn"
	"github.com/attention-span-ai/tego/internal/check/status"
	"github.com/attention-span-ai/tego/internal/ledger"
	"testing"
	"time"
)

// textOf is the file p proposes.
func textOf(t *testing.T, p *learn.Proposal) string {
	t.Helper()
	text, err := p.Text()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func gapsLine(r *drift.Report) string { return gaps.Line(r.Gaps) }

func statusDerive(r *ledger.Reader, now uint64) (string, error) {
	s, err := status.Derive(r, true, time.Now(), 0, status.WithMonoNow(func() uint64 { return now }))
	if err != nil {
		return "", err
	}
	return string(s.St), nil
}
