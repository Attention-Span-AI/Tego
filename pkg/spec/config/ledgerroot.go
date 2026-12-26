// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// The refusals of ResolveLedgerRoot.
var (
	// ErrLedgerRootEmpty is a machine with no ledger_root.
	ErrLedgerRootEmpty = errors.New("empty ledger_root")
	// ErrLedgerRootHome is a "~/" ledger_root this process may not expand: the passwd database names no home for the
	// invoking uid and $HOME may not stand in for it, because the binary was executed with AT_SECURE set (the one
	// environment variable the Trust section of spec/config/v0 exists to neutralise), or that could not be told. The
	// ledger root decides where the audit ledger is written and where `gc` deletes. Returned before anything is created.
	ErrLedgerRootHome = errors.New("ledger_root needs a home the passwd database does not name")
	// ErrLedgerRootRelative is a ledger_root that is not an absolute path once a leading "~/" is expanded.
	ErrLedgerRootRelative = errors.New("ledger_root is not absolute")
)

// ResolveLedgerRoot is the machine's ledger_root as an absolute path, a leading "~/" expanded against the invoking
// user's home (Machine.Home, which Load fills from the passwd entry, or, when it is empty, $HOME through envHome).
// It is the one rule the engine's run, stop, status and gc and tego-control's dashboard all resolve the root by, so
// they agree on where a run directory lives. secureExec says whether the binary was executed with AT_SECURE set
// (DetectSecureExec); when it is, or cannot be told, an empty Machine.Home is not replaced by $HOME: a process that
// cannot read its own auxv must not resolve $HOME either. The errors wrap ErrLedgerRootEmpty, ErrLedgerRootHome and
// ErrLedgerRootRelative, or are envHome's own.
func ResolveLedgerRoot(m *Machine, secureExec func() (bool, error), envHome func() (string, error)) (string, error) {
	root := m.LedgerRoot.Value
	if root == "" {
		return "", ErrLedgerRootEmpty
	}
	if strings.HasPrefix(root, "~/") {
		home := m.Home
		if home == "" {
			secure, err := secureExec()
			if err != nil || secure {
				return "", fmt.Errorf("%w: %q, and the passwd database names no home for the invoking uid (set ledger_root to an absolute path)", ErrLedgerRootHome, root)
			}
			h, err := envHome()
			if err != nil {
				return "", fmt.Errorf("ledger_root %q: %w", root, err)
			}
			home = h
		}
		root = filepath.Join(home, root[2:])
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("%w: %q", ErrLedgerRootRelative, root)
	}
	return root, nil
}
