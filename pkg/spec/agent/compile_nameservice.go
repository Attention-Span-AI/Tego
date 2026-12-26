// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// nameServiceSockets are the places the name-service daemon's socket is reached at (/var/run is a link to /run on every
// system that has the socket at all, and the entry may spell either).
var nameServiceSockets = []string{"/var/run/nscd/socket", "/run/nscd/socket"}

// nsswitchLimit bounds the read of /etc/nsswitch.conf, a file of a few hundred bytes.
const nsswitchLimit = 64 << 10

// nameServiceDatabases are the databases the daemon answers (nscd's: passwd, group, hosts, services, netgroup, and
// initgroups, which the daemon takes from passwd and group), in the order the note lists their sources.
var nameServiceDatabases = []string{"passwd", "group", "initgroups", "hosts", "services", "netgroup"}

// nameServiceSocketOf says whether a net entry reaches the name-service daemon's socket, and whether that socket exists on
// this machine. It decides by where the entry leads, as daemonSocketOf does for the build daemons: the entry's declared
// path, the place it resolves to and the socket's identity (device and inode, which a bind mount or a link of the socket
// shares), so another spelling of the path is the same socket. An entry whose socket does not exist here is known by its
// path alone.
func (k *compiler) nameServiceSocketOf(r NetRule) (reaches, exists bool) {
	for _, d := range nameServiceSockets {
		sock, err := os.Stat(filepath.Join(k.o.socketRoot, d))
		if err == nil && sock.Mode()&os.ModeSocket != 0 {
			exists = true
		}
		if r.UnixPath == d || r.UnixResolved == d {
			reaches = true
		}
		if err != nil {
			continue
		}
		for _, p := range []string{r.UnixPath, r.UnixResolved} {
			if p == "" {
				continue
			}
			if fi, err := os.Stat(p); err == nil && os.SameFile(fi, sock) {
				reaches = true
			}
		}
	}
	return reaches, exists
}

// nameServiceSources are the sources /etc/nsswitch.conf names for the databases the daemon answers, one "database: a b c"
// phrase each, as of this compile; "" with the reason when the file cannot be read. The file is a store link on NixOS and
// is read through the link; it is data at compile time and decides nothing.
func (k *compiler) nameServiceSources() (sources, why string) {
	path := k.o.nsswitch
	if path == "" {
		path = "/etc/nsswitch.conf"
	}
	data, err := readSmallErr(path, nsswitchLimit, true)
	if err != nil {
		return "", path + " could not be read here (" + err.Error() + "), so the sources are not listed"
	}
	have := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		db, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if f := strings.Fields(rest); len(f) > 0 {
			have[strings.TrimSpace(db)] = strings.Join(f, " ")
		}
	}
	var out []string
	for _, db := range nameServiceDatabases {
		if s, ok := have[db]; ok {
			out = append(out, db+": "+s)
		}
	}
	if len(out) == 0 {
		return "", path + " names no source for passwd, group or hosts, so the sources are not listed"
	}
	return strings.Join(out, "; "), ""
}

// nameServiceEntries is ADR 0174 D13: the name-service daemon's socket stays refused by default, and a contract that
// admits it says so by name. An entry (net.allow or net.ask) that reaches the socket gets a note saying what that lets
// the run ask the daemon and which sources of /etc/nsswitch.conf the daemon asks for it; beside net.dns.mode off or
// broker it is a contradiction, an error where the socket exists here (the daemon resolves names for the run, which the
// mode removes the run's transport for) and a warning where it does not. Nothing is allowed or refused differently.
func (k *compiler) nameServiceEntries() {
	for _, rules := range [][]NetRule{k.rt.Net, k.rt.NetAsk} {
		for _, r := range rules {
			if r.Runtime != "" || r.Proto != ProtoUnix || r.Abstract || r.Verdict != VerdictAllow && r.Verdict != VerdictAsk {
				continue
			}
			reaches, exists := k.nameServiceSocketOf(r)
			if !reaches {
				continue
			}
			if mode := k.rt.DNS.Mode; mode == "off" || mode == "broker" {
				msg := r.RuleName() + " lets the run ask the name-service daemon to resolve names, which net.dns.mode: " + mode +
					" removes the run's own way of doing: the two contradict each other"
				fix := "remove the entry, or set net.dns.mode to system"
				if exists {
					k.ds.errorf(r.Pos, CodeContradiction, "%s", msg).fix("%s", fix)
				} else {
					k.ds.warnf(r.Pos, CodeNameService, "%s (the socket does not exist on this machine, so this is a warning here and an error where it does)", msg).fix("%s", fix)
				}
				continue
			}
			sources, why := k.nameServiceSources()
			asks := "the daemon asks the sources of /etc/nsswitch.conf as of this compile: " + sources
			if sources == "" {
				asks = why
			}
			// A link (or a bind, or a hard link) to the socket is the daemon by identity, but a program connects to the socket by
			// its own name, and the entry allows the text it was written with: the clause says what will not happen.
			where := ""
			if !slices.Contains(nameServiceSockets, r.UnixPath) {
				where = ". Programs look names up through " + nameServiceSockets[0] + " (on some systems " + nameServiceSockets[1] +
					"), which this entry's text, " + r.UnixPath + ", does not allow, so their lookups are still refused: name that path in the entry"
			}
			k.ds.warnf(r.Pos, CodeNameService, "%s lets the run ask the name-service daemon, which runs outside it, about any user, group or host name; %s. "+
				"Whatever those sources reach (a directory server, multicast queries on the local network, systemd's machines and users) is reached "+
				"for the run, and the record shows the connect and not the names asked%s", r.RuleName(), asks, where).
				fix("keep the entry only if an account or a host the run needs comes from one of those sources; without it the run looks names up itself, which works for the accounts in /etc/passwd and for DNS names").plainNote()
		}
	}
}
