// SPDX-License-Identifier: AGPL-3.0-only

package identity

import (
	"strings"
	"testing"
)

func TestLinkRefusedWordsNameTheLinkAndTheTwoWaysOut(t *testing.T) {
	got := LinkRefusedWords("/home/a/.tego")
	for _, want := range []string{"/home/a/.tego is a link", "does not follow a link", "real folder", "bind mount"} {
		if !strings.Contains(got, want) {
			t.Errorf("LinkRefusedWords = %q, want it to contain %q", got, want)
		}
	}
}
