// SPDX-License-Identifier: AGPL-3.0-only

//go:build !amd64

package main

import "golang.org/x/sys/unix"

// auditArch is AUDIT_ARCH_AARCH64, and readlinkCalls is readlinkat, the only readlink of arm64's generic syscall table.
// On another arch the filter matches no call, and the own-filter control fails the fixture.
const auditArch = 0xC00000B7

var readlinkCalls = []uint32{unix.SYS_READLINKAT}
