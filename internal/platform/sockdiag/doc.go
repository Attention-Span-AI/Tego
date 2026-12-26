// SPDX-License-Identifier: AGPL-3.0-only

// Package sockdiag is the one place Tego asks the kernel's socket-diagnostics netlink family (sock_diag(7)) about a TCP
// socket by its exact tuple: the request, the one exchange on a socket of its own, and the probe that tells a kernel
// with no TCP diagnostics (inet_diag or tcp_diag not loaded, which answers every lookup ENOENT, as it answers a tuple no
// socket has) from a miss. The forwarder (the run's peer by inode) and the dashboard's peer check (a TCP client's cgroup)
// each read their own answer, which differs in what it keeps; the request, the exchange and the probe were copied between
// them and are here once. The supervisor asks who listens on a port of this computer (TCPSocket, ADR 0206).
//
// Imports: internal/platform/sys, golang.org/x/sys/unix and the standard library.
// Must not import: internal/runtime, internal/control, internal/policy, internal/bpf.
package sockdiag
