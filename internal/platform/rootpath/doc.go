// SPDX-License-Identifier: AGPL-3.0-only

// Package rootpath decides whether a path leads to a file that only root can have put there: Walk resolves the path
// one component at a time and checks every directory searched and every link followed on the way, not only the file
// it ends at. tego uses it for the programs it starts outside a run's rules by a name it looked up: the systemd-run
// of the user-scope handoff (internal/guide) and the desktop notifier (internal/cli). The one directory admitted
// although a group can write it is the Nix store, by name and mode (Walk's doc says how).
//
// Imports: standard library, golang.org/x/sys/unix
// Must not import: any other package of this module
package rootpath
