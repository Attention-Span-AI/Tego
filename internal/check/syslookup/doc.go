// SPDX-License-Identifier: AGPL-3.0-only

// Package syslookup says whether a connection's destination is a routine system lookup: a unix socket the C library
// and system services open on their own for name, user and host lookups (nscd, systemd's userdb and resolved, the
// D-Bus system and session buses), or a DNS lookup: a query the engine named net.resolver, or port 53 on this machine.
// Such a connection carries none of the run's own data. Port 53 of any other address is no lookup: the line's rule, not
// the port, says what the run's resolvers are. It also says whether a socket call names no place at all (NoPlace): an
// AF_UNSPEC connect, a name lookup's address probe, or the kernel's netlink socket.
//
// One classifier serves both sides: the engine-side receipt (internal/check/receipt, its Connections section and
// tego watch's "seen:" line) and the dashboard's verdict (internal/control/ledgerview wraps it), so the terminal and
// the page never disagree about whether nscd, or an AF_UNSPEC reset, is a place the run sent something to. It is a
// pure function over strings: no I/O, no clock.
//
// Imports: the standard library (strings) and pkg/spec/record, which holds the socket list the ledger shares
// Must not import: anything under internal/, or any other pkg/
package syslookup
