// SPDX-License-Identifier: AGPL-3.0-only

// Package wslmarks counts the marks that say this machine is a WSL 2 distribution: the kernel release, WSL's launcher
// folder and its binfmt_misc entries (ADR 0100). It is a leaf that both internal/platform/peer (whose gate holds a peer on
// WSL) and internal/platform/whereami (which tells a host, a container and WSL, and is read by peer for the container's
// words) import, so neither needs the other for it.
package wslmarks
