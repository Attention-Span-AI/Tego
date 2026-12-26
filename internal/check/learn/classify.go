// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"path"
	"regexp"
	"strings"
)

// runtimeDirRE is a path under a user's runtime directory, /run/user/<uid> (/var/run is a link to /run).
var runtimeDirRE = regexp.MustCompile(`^/(var/)?run/user/[0-9]+(/|$)`)

// sshAgentDirRE is the directory OpenSSH's ssh-agent makes its socket in, /tmp/ssh-XXXXXXXXXX/agent.<pid>.
var sshAgentDirRE = regexp.MustCompile(`^/tmp/ssh-[^/]+/agent\.[0-9]+$`)

// dangerous is why a unix socket is never proposed as an endpoint, or "". Each is a daemon whose socket gives the
// agent a way out of the run or at the user's credentials (the list agent.hostSockets keeps for compile's
// warning, which this one is kept in step with by hand: pkg/spec/agent does not export it).
//
// The socket's name is the abstract name when it starts with "@", else its path. The names here are matched on the
// string the agent connected to, which the record keeps as written: a link the agent made to one of them is not
// seen, and that is a limit of reading a record, not a decision.
func dangerous(sock string) string {
	abstract := strings.HasPrefix(sock, "@")
	name := strings.TrimPrefix(sock, "@")
	if !abstract {
		name = path.Clean(sock)
	}
	base := path.Base(name)
	switch {
	case name == "/tmp/.X11-unix" || strings.HasPrefix(name, "/tmp/.X11-unix/"):
		return "the X server, which takes keystrokes into every other window"
	case strings.HasPrefix(name, "/org/freedesktop/systemd1"), strings.HasPrefix(name, "/org/freedesktop/DBus"),
		strings.HasPrefix(name, "/tmp/dbus-"):
		return "a D-Bus or systemd bus, through which a command can be started outside the run"
	case !abstract && base == "bus" && runtimeDirRE.MatchString(name):
		return "the D-Bus session bus, through which systemd-run --user starts a command outside the run"
	case !abstract && base == "system_bus_socket":
		return "the D-Bus system bus"
	case !abstract && base == "private" && (path.Base(path.Dir(name)) == "systemd"):
		return "systemd's private socket (the service manager's own API)"
	case strings.HasPrefix(base, "S.gpg-agent") || strings.HasPrefix(base, "S.dirmngr"):
		return "gpg-agent, which signs and decrypts with your keys (its SSH socket included)"
	case !abstract && (sshAgentDirRE.MatchString(name) || base == "openssh_agent" || base == "ssh-agent.socket" ||
		strings.HasSuffix(name, "/keyring/ssh") || strings.HasSuffix(name, "/gcr/ssh")):
		return "an SSH agent, which signs with keys the agent cannot read"
	case !abstract && base == "socket" && path.Base(path.Dir(name)) == "daemon-socket" && isNixOrGuixState(path.Dir(path.Dir(name))):
		return "the Nix daemon, which builds and downloads as root outside the run's rules (a trusted Nix user is root through it), with none of it in the record"
	case !abstract && (name == "/var/run/nscd/socket" || name == "/run/nscd/socket"):
		return nameServiceWhy
	case !abstract && name == "/var/lib/sss/pipes/nss":
		return "SSSD's user and group service (like the name-service daemon's socket: " + nameServiceWhy + ")"
	case base == "docker.sock":
		return "the Docker daemon, root-equivalent"
	case base == "podman.sock" || base == "containerd.sock":
		return "a container daemon, root-equivalent"
	}
	return ""
}

// nameServiceWhy is why the name-service daemon's socket is never proposed. A program asks it first for every lookup and falls
// back to its own resolver when refused, so a recording cannot tell a lookup that needed the daemon from one that did not, and an
// entry for it lets the run ask the daemon about any user, group or host name (ADR 0174 D13): a choice for the person, who adds it
// by hand when an account or a host the run needs comes from a directory or the local network.
const nameServiceWhy = "the name-service daemon's socket: programs fall back to their own lookup when it is refused, and an entry for it lets the run ask the daemon about any user, group or host name, which `tego rules check` says; add it by hand if an account or a host the run needs comes from a directory or the local network"

// isNixOrGuixState is a daemon's state folder, the one that holds daemon-socket: /nix/var/nix, /var/guix, or a folder
// of either name where NIX_STATE_DIR or Guix's state directory was moved. The same socket shapes agent.hostSockets names.
func isNixOrGuixState(dir string) bool {
	b := path.Base(dir)
	return b == "nix" || b == "guix"
}

// Suspicious pathname shapes overlap built-in refusals, but a recording does not
// carry the runtime roots, home or environment-derived entries needed to prove membership.
var (
	// muxDirRE is a terminal multiplexer's or editor server's per-user directory: tmux's tmux-<uid> (in /tmp or in
	// $TMUX_TMPDIR, so anywhere), screen's S-<user> and ~/.screen, Emacs's /tmp/emacs<uid> and Neovim's /tmp/nvim.<user>.
	muxDirRE = regexp.MustCompile(`(^|/)tmux-[0-9]+/|^/(var/)?run/screen/S-[^/]+/|(^|/)\.screen/|^/tmp/emacs[0-9]+/|^/tmp/nvim\.[^/]+/`)
	// tegoDirRE is a path in tego's own home, ~/.tego, whoever's home it is.
	tegoDirRE = regexp.MustCompile(`(^|/)\.tego(/|$)`)
)

// builtinRefused withholds suspicious paths conservatively. It must not reconstruct
// the enforcing machine's built-ins from the reader's current environment.
const builtinSocketUncertain = "it may be refused by a built-in rule on the machine where the agent runs; the recording lacks the runtime, home and environment context to tell. Check there with: tego rules check <agent.yaml> (shows that contract's built-in refusals)"

func (l *Learner) builtinRefused(sock string) string {
	p := path.Clean(sock)
	switch {
	case !path.IsAbs(p):
		return ""
	case runtimeDirRE.MatchString(p):
		return "a socket under a runtime-like directory; " + builtinSocketUncertain
	case muxDirRE.MatchString(p):
		return "a possible terminal multiplexer or editor server socket; " + builtinSocketUncertain
	case tegoDirRE.MatchString(p) || l.stateConflict(p) != "":
		return "a socket under a state-like path; " + builtinSocketUncertain
	}
	return ""
}

// classifyUnix decides one unix destination, "unix:<path>" or "unix:@<abstract name>".
func (l *Learner) classifyUnix(dst string) (entry, note string, left *Excluded) {
	sock, ok := strings.CutPrefix(dst, "unix:")
	if !ok || sock == "" || sock == "@" {
		return "", "", &Excluded{What: dst, Why: "not a socket path or abstract name"}
	}
	if why := dangerous(sock); why != "" {
		return "", "", &Excluded{What: dst, Why: why}
	}
	abstract := strings.HasPrefix(sock, "@")
	if why := l.builtinRefused(sock); !abstract && why != "" {
		return "", "", &Excluded{What: dst, Why: why}
	}
	created := !abstract && l.touched[path.Clean(sock)]
	if !plain(sock) {
		return "", "", &Excluded{What: dst, Why: "the name is not a plain path (a control or pattern character in it)"}
	}
	if !abstract && !path.IsAbs(sock) {
		return "", "", &Excluded{What: dst, Why: "not an absolute path"}
	}
	if created {
		note = "a socket the run created"
	}
	return "unix:" + sock, note, nil
}
