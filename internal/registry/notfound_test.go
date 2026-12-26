// SPDX-License-Identifier: AGPL-3.0-only

package registry

import (
	"errors"
	"strings"
	"testing"
)

// TestANameNobodyHasSendsNoOneToWriteTheRegistry: a file made there by hand is group-writable where the umask is 002,
// and is then refused; the commands that save rules make it as it must be.
func TestANameNobodyHasSendsNoOneToWriteTheRegistry(t *testing.T) {
	l := newLayout(t)
	_, err := l.places.Resolve("nope")
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeNotFound {
		t.Fatalf("err = %v, want %s", err, CodeNotFound)
	}
	for _, want := range []string{"tego rules import <file>", "tego setup", "give the contract's path"} {
		if !strings.Contains(e.Fix, want) {
			t.Errorf("fix %q does not say %q", e.Fix, want)
		}
	}
	if strings.Contains(e.Fix, "create ") || strings.Contains(e.Fix, "nope.yaml") {
		t.Errorf("fix %q still says to make the file", e.Fix)
	}
}
