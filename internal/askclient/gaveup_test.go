// SPDX-License-Identifier: AGPL-3.0-only

package askclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/askproto"
)

// TestGaveUp: an error from this side (a deadline, a cancelled context, a connection closed with no reply) leaves it open
// whether the broker did what was asked; a refusal the broker sent does not.
func TestGaveUp(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"a deadline on the connection", fmt.Errorf("read: %w", os.ErrDeadlineExceeded), true},
		{"a context deadline", context.DeadlineExceeded, true},
		{"a cancelled context", context.Canceled, true},
		{"a connection closed with no reply", io.EOF, true},
		{"a refusal from the broker", askproto.ErrNotStanding, false},
		{"a refusal that is an error", errors.New("ask: unavailable"), false},
		{"nothing", nil, false},
	} {
		if got := GaveUp(c.err); got != c.want {
			t.Errorf("%s: GaveUp = %v, want %v", c.name, got, c.want)
		}
	}
}
