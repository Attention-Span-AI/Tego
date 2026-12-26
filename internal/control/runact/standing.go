// SPDX-License-Identifier: AGPL-3.0-only

package runact

import (
	"context"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
)

// Standing lists the standing answers the live run holds, oldest first, and how many more the reply could not hold: the
// ones a person gave "always" in it and the ones it started with from the agent's earlier runs (ask.remember). It is
// `tego ask standing <run>`.
func Standing(ctx context.Context, root, run string) ([]askproto.StandingItem, int, error) {
	dir, err := runDir(root, run)
	if err != nil {
		return nil, 0, err
	}
	target, err := askclient.Launcher(dir) // the verified launcher pidfd stays open through the exchange
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = target.Close() }()
	return askclient.Standing(ctx, dir, target.PID())
}

// Forgot is what a forget took back.
type Forgot struct {
	Run string
	// N is how many answers were taken back.
	N int
}

// Forget takes back the standing answer askID of the live run, or every one when askID is empty, as `tego ask forget` does.
// Each is recorded in the run before it is removed (askproto.ErrNotStanding for an id that does not stand).
func Forget(ctx context.Context, root, run, askID string) (Forgot, error) {
	dir, err := runDir(root, run)
	if err != nil {
		return Forgot{}, err
	}
	if askID != "" && !askproto.ValidID(askID) {
		return Forgot{}, ErrBadAsk
	}
	target, err := askclient.Launcher(dir)
	if err != nil {
		return Forgot{}, err
	}
	defer func() { _ = target.Close() }()
	n, err := askclient.Forget(ctx, dir, target.PID(), askID)
	return Forgot{Run: run, N: n}, err
}
