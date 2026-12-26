// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"testing"
)

// TestResolveLedgerRoot: the one rule the engine and the dashboard resolve ledger_root by.
func TestResolveLedgerRoot(t *testing.T) {
	notSecure := func() (bool, error) { return false, nil }
	secure := func() (bool, error) { return true, nil }
	unreadable := func() (bool, error) { return false, errors.New("no auxv") }
	home := func() (string, error) { return "/home/env", nil }
	noHome := func() (string, error) { return "", errors.New("no $HOME") }
	for _, tc := range []struct {
		name         string
		root, mhome  string
		secure       func() (bool, error)
		env          func() (string, error)
		want         string
		wantErr, not error
	}{
		{"an absolute root", "/var/tego", "", notSecure, home, "/var/tego", nil, nil},
		{"the passwd home", "~/.tego/runs", "/home/pw", notSecure, home, "/home/pw/.tego/runs", nil, nil},
		{"the passwd home beats $HOME", "~/x", "/home/pw", secure, home, "/home/pw/x", nil, nil},
		{"$HOME when no passwd home and not secure", "~/x", "", notSecure, home, "/home/env/x", nil, nil},
		{"never $HOME when secure", "~/x", "", secure, home, "", ErrLedgerRootHome, nil},
		{"never $HOME when the auxv cannot be read", "~/x", "", unreadable, home, "", ErrLedgerRootHome, nil},
		{"no $HOME at all", "~/x", "", notSecure, noHome, "", nil, ErrLedgerRootHome},
		{"empty", "", "/home/pw", notSecure, home, "", ErrLedgerRootEmpty, nil},
		{"relative", "runs", "/home/pw", notSecure, home, "", ErrLedgerRootRelative, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Machine{Home: tc.mhome}
			m.LedgerRoot.Value = tc.root
			got, err := ResolveLedgerRoot(m, tc.secure, tc.env)
			if got != tc.want || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || (tc.wantErr == nil && tc.want != "" && err != nil) ||
				(tc.not != nil && errors.Is(err, tc.not)) || (tc.want == "" && err == nil) {
				t.Errorf("ResolveLedgerRoot = %q, %v; want %q, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
