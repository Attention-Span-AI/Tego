// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64

package main

import "golang.org/x/sys/unix"

// auditArch is AUDIT_ARCH_X86_64, and readlinkCalls are x86-64's readlink and readlinkat.
const auditArch = 0xC000003E

var readlinkCalls = []uint32{unix.SYS_READLINK, unix.SYS_READLINKAT}
