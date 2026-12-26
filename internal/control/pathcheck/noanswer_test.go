// SPDX-License-Identifier: AGPL-3.0-only

package pathcheck

import (
	"context"
	"errors"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
)

// A write for which no helper was asked, because an earlier check spent the scope's location time, changed nothing:
// it is not a lost answer. No helper starts in this test.
func TestARequestNeverStartedIsNotALostAnswer(t *testing.T) {
	restore := contracts.StretchChecks(0)
	defer restore()
	ctx, cancel := context.WithCancel(contracts.WithScope(context.Background()))
	defer cancel()

	_, err := contracts.HelperExchange(ctx, "a-write", nil)
	if err == nil || !IsUnanswered(err) || IsBusy(err) {
		t.Fatalf("%v: want the refusal of a spent location budget", err)
	}
	if errors.Is(NoAnswer(err), ErrNoAnswer) {
		t.Errorf("%v is called a lost answer, and nothing was asked", err)
	}

	cancel()
	if _, err = contracts.HelperExchange(ctx, "a-write", nil); errors.Is(NoAnswer(err), ErrNoAnswer) {
		t.Errorf("%v is called a lost answer, and nothing was asked", err)
	}
}
