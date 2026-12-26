// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"slices"
	"strings"
)

// UserDatabaseSockets are the unix sockets of the user and group database lookups the C library makes on its own for
// nearly every program: the name-service daemon's (nscd, and NixOS's nsncd, which listens at the same paths), SSSD's
// user and group pipe, and systemd's user database. An entry ending in "/" is a directory. The reason file leaves out
// a refused connect to one of these (internal/ledger); it is a part of SystemLookupSockets, which the receipt and the
// dashboard fold, so the two cannot drift.
var UserDatabaseSockets = []string{
	"/run/nscd/socket", "/var/run/nscd/socket",
	"/var/lib/sss/pipes/nss", // SSSD's user and group pipe: glibc's sss module opens it with no nscd in between
	"/run/systemd/userdb/", "/var/run/systemd/userdb/",
}

// SystemLookupSockets are the unix sockets the C library and system services open on their own for name, user and
// host lookups: UserDatabaseSockets, systemd's resolved and the D-Bus system bus. An entry ending in "/" is a
// directory. The receipt and the dashboard fold a connection to one as a routine lookup (internal/check/syslookup).
var SystemLookupSockets = append(slices.Clone(UserDatabaseSockets),
	"/run/systemd/resolve/", "/var/run/systemd/resolve/",
	"/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket",
)

// matchesSocket reports whether p, a path, is one of list (a directory entry matches what is below it).
func matchesSocket(p string, list []string) bool {
	for _, s := range list {
		if strings.HasSuffix(s, "/") {
			if strings.HasPrefix(p, s) {
				return true
			}
		} else if p == s {
			return true
		}
	}
	return false
}

// IsUserDatabaseSocket reports whether target ("unix:<path>" or a bare path) names one of UserDatabaseSockets. Unlike
// IsSystemLookupSocket it is false for D-Bus (the system bus and a user's session bus) and for resolved: a refused
// connect to those is often why a tool the model ran failed.
func IsUserDatabaseSocket(target string) bool {
	return matchesSocket(strings.TrimPrefix(target, "unix:"), UserDatabaseSockets)
}

// IsSystemLookupSocket reports whether target (a connection's destination, "unix:<path>", or a bare path) names one
// of SystemLookupSockets, or a user's D-Bus session bus (/run/user/<uid>/bus), which desktop libraries open on their
// own in the same way.
func IsSystemLookupSocket(target string) bool {
	p := strings.TrimPrefix(target, "unix:")
	if uid, ok := strings.CutPrefix(p, "/run/user/"); ok {
		if n, ok := strings.CutSuffix(uid, "/bus"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
			return true
		}
	}
	return matchesSocket(p, SystemLookupSockets)
}
