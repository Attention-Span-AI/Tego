// SPDX-License-Identifier: AGPL-3.0-only

package runact

import (
	"context"
	"errors"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
)

// TestLostAnswerIsNotARefusal: a block whose helper wrote it and whose answer did not come in time is ErrNoAnswer, which
// is no word that nothing was done: the run holds the block. A helper that never started changed nothing, and is not.
func TestLostAnswerIsNotARefusal(t *testing.T) {
	outsideRun(t)
	root, dir := liveDir(t, `"tier":"landlock","command":["sh"],"record_minor":26`)
	holdRunLock(t, dir)
	real := blockCall
	t.Cleanup(func() { blockCall = real })
	blockCall = func(ctx context.Context, name string, in, out any) error {
		if err := real(ctx, name, in, out); err != nil {
			t.Fatal(err)
		}
		return contracts.CheckUnavailable(context.DeadlineExceeded)
	}
	_, err := Block(t.Context(), root, liveRun, "exec", "git", true)
	if !errors.Is(err, ErrNoAnswer) || !errors.Is(err, context.DeadlineExceeded) || !pathcheck.IsUnanswered(err) {
		t.Fatalf("the answer was lost: %v", err)
	}
	lb, lerr := Live(root, liveRun)
	if _, held := lb.Serials["exec:git"]; lerr != nil || !held {
		t.Fatalf("the run's blocks: %+v %v", lb, lerr)
	}

	blockCall = func(context.Context, string, any, any) error {
		return &pathcheck.RemoteError{Message: pathcheck.StartFailed}
	}
	if _, err := Block(t.Context(), root, liveRun, "exec", "ls", true); err == nil || errors.Is(err, ErrNoAnswer) {
		t.Errorf("no helper started, so nothing was asked: %v", err)
	}
}
