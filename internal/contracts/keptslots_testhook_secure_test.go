// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package contracts

import (
	"errors"
	"testing"
)

// A test build that cannot tell whether it runs with AT_SECURE keeps no folder: an unreadable auxv must not leave the
// developer's /run/user/<uid>/tego in reach.
func TestKeptSlotsHookFailsClosedWhenSecureExecIsUnknown(t *testing.T) {
	const product = "/run/user"
	for _, tc := range []struct {
		name   string
		detect func() (bool, error)
		want   string
	}{
		{"not secure", func() (bool, error) { return false, nil }, "/k"},
		{"secure keeps the product's folder", func() (bool, error) { return true, nil }, product},
		{"unreadable auxv", func() (bool, error) { return false, errors.New("no auxv") }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := testKeptSlotRoot(product, "/k", tc.detect); got != tc.want {
				t.Fatalf("the folder is %q, want %q", got, tc.want)
			}
		})
	}
}

// A value that is not an absolute, clean path gives no folder: a relative one would resolve against the working folder.
func TestKeptSlotsHookRefusesAPathThatIsNotAbsoluteAndClean(t *testing.T) {
	notSecure := func() (bool, error) { return false, nil }
	for _, tc := range []struct{ name, value, want string }{
		{"absolute and clean", "/tmp/k", "/tmp/k"},
		{"unset", "", ""},
		{"relative", "k/slots", ""},
		{"dot relative", "./k", ""},
		{"parent step", "/tmp/../k", ""},
		{"trailing slash", "/tmp/k/", ""},
		{"doubled slash", "/tmp//k", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := testKeptSlotRoot("/run/user", tc.value, notSecure); got != tc.want {
				t.Fatalf("the folder for %q is %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}
