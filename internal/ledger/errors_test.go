// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"errors"
	"strings"
	"testing"
)

func TestLinkRefusedSaysItIsALinkAndHowToGoOn(t *testing.T) {
	err := linkRefused("/home/a/.tego")
	if !errors.Is(err, ErrLinkRefused) {
		t.Fatalf("linkRefused = %v, want ErrLinkRefused", err)
	}
	for _, want := range []string{"/home/a/.tego is a link", "real folder", "bind mount"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("linkRefused = %q, want it to contain %q", err, want)
		}
	}
}
