// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package proc

func processIdentity(pid int) (Identity, error) { return New().Identity(pid) }
