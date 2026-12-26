// SPDX-License-Identifier: AGPL-3.0-only

package record

import "testing"

func TestSystemLookupSocketPredicates(t *testing.T) {
	for _, c := range []struct {
		target        string
		lookup, users bool
	}{
		{"unix:/var/run/nscd/socket", true, true},
		{"/run/nscd/socket", true, true},
		{"unix:/var/lib/sss/pipes/nss", true, true},
		{"unix:/run/systemd/userdb/io.systemd.Multiplexer", true, true},
		{"unix:/run/systemd/resolve/io.systemd.Resolve", true, false},
		{"unix:/run/dbus/system_bus_socket", true, false},
		{"unix:/var/run/dbus/system_bus_socket", true, false},
		{"unix:/run/user/1000/bus", true, false},
		{"unix:/run/user/1000/bus2", false, false},
		{"unix:/var/run/docker.sock", false, false},
		{"203.0.113.9:443", false, false},
	} {
		if got := IsSystemLookupSocket(c.target); got != c.lookup {
			t.Errorf("IsSystemLookupSocket(%q) = %v, want %v", c.target, got, c.lookup)
		}
		if got := IsUserDatabaseSocket(c.target); got != c.users {
			t.Errorf("IsUserDatabaseSocket(%q) = %v, want %v", c.target, got, c.users)
		}
	}
	for _, s := range UserDatabaseSockets {
		if !IsSystemLookupSocket(s) {
			t.Errorf("%q is a user database socket and not a system lookup socket", s)
		}
	}
}
