// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// NixDaemonSocket is the socket every Nix client reaches the daemon through. Any local user may connect (mode 666); the
// daemon then builds and downloads as root, with its own network and outside this run's cgroup and rules.
const NixDaemonSocket = "/nix/var/nix/daemon-socket/socket"

// NixDaemonWhat is what the Nix daemon's socket gives, in words for someone who does not know Nix: a refused line, the
// receipt, the host_sockets warning and tego events say it.
const NixDaemonWhat = "the Nix daemon (the system service that downloads, builds and installs software as root for any user who asks): its builds and downloads run as root outside this run's rules"

// GuixDaemonSocket is the same socket of Guix's daemon.
const GuixDaemonSocket = "/var/guix/daemon-socket/socket"

// daemonSockets are the build daemons' sockets daemonSocketEscape recognises, with what each is called in the finding.
var daemonSockets = []struct{ path, name string }{
	{NixDaemonSocket, "the Nix daemon"},
	{GuixDaemonSocket, "the Guix daemon"},
}

// daemonSocketOf is the build daemon a net.allow entry reaches, or "". It decides by where the entry leads, not by how it
// is written: the entry's declared path, the place it resolves to (a link to the socket, a link in its directory) and the
// socket's identity (device and inode, which a bind mount or a hard link of the socket shares) are each compared with
// the daemon's, so another spelling of the path is the same socket. An entry whose target does not exist yet is
// compared by path alone.
func (k *compiler) daemonSocketOf(r NetRule) string {
	for _, d := range daemonSockets {
		if r.UnixPath == d.path || r.UnixResolved == d.path {
			return d.name
		}
		daemon, err := os.Stat(filepath.Join(k.o.socketRoot, d.path))
		if err != nil {
			continue
		}
		for _, p := range []string{r.UnixPath, r.UnixResolved} {
			if p == "" {
				continue
			}
			if fi, err := os.Stat(p); err == nil && os.SameFile(fi, daemon) {
				return d.name
			}
		}
	}
	return ""
}

// daemonSocketEscape is the finding on a net.allow entry that admits a build daemon. Nothing is refused or allowed
// differently: the entry works as written, and the finding says what it gives, the way container-socket-escape does for
// Docker. The build and the fetch the daemon runs are its own, not the run's: it fetched from the internet for a run that
// had no host allowed, sent a project file's text out in a fetch's address, and ran programs outside the contract, and
// the record held only the connect lines. For a user in Nix's trusted-users the socket is root itself.
func (k *compiler) daemonSocketEscape() {
	for _, r := range k.rt.Net {
		if r.Runtime != "" || r.Proto != ProtoUnix || r.Abstract || r.Verdict != VerdictAllow {
			continue
		}
		name := k.daemonSocketOf(r)
		if name == "" {
			continue
		}
		k.ds.warnf(r.Pos, CodeDaemonSocketEscape, "%s admits %s, the system service that downloads, builds and installs software as root for any user who asks. "+
			"That gives the run root's builds, which can run programs the contract does not name, and root's network, which fetches "+
			"whatever net allows and can carry a project file's text out in an address, and adds files to the store; none of it is in the "+
			"run's record, which shows only the connect. A user in Nix's trusted-users is root through this socket", r.RuleName(), name).
			fix("run the nix commands (nix-shell, nix build) outside the run, or build the tools into the system first so the agent needs no daemon; " +
				"keep this entry only for an agent you trust with root's builds, and expect an exec.allow list to refuse what the daemon builds until it names it")
	}
}

// storeDenyReadWarnings warns, once per row, on every deny_read row (the contract's, a preset's or a built-in one) that
// resolves into the Nix store, as home-manager's ~/.aws -> /nix/store/... does. Every local user can read the store, so a
// row there protects little, and what it does depends on what the row is:
//   - a file: the row stops this run from opening that one name; every other path to the same content (its other store
//     names, a link, /nix/store/.links on an optimised store) stays open to the run and to every other program;
//   - a folder: the row protects nothing, and on an optimised store, where every loader has a second name, the run
//     refuses every dynamic program at its start ("a protected folder inside the store", ADR 0174 D5). Said here, before
//     the run, not only by the run's exit 125.
//
// The refusal itself is the landlock code's and is not changed here.
func (k *compiler) storeDenyReadWarnings() {
	inStore := func(p string) bool {
		return p == wrapperStore || UnderStore(wrapperStore, p) || strings.HasPrefix(p, nixStoreDir+"/")
	}
	for _, r := range k.rt.FS {
		if r.Kind != FSDenyRead {
			continue
		}
		at := r.Governed()
		if !inStore(at) {
			continue
		}
		pos := r.Pos
		if pos.File == "" {
			pos = k.cpos
		}
		if fi, err := os.Stat(at); err == nil && !fi.IsDir() {
			k.ds.warnf(pos, CodeStoreDenyRead, "deny_read %s%s is a file in %s, which every user of the machine can read: the entry stops this run "+
				"from opening that one name; every other path to the same content stays open to it and to every other program, so the secret is not protected",
				r.Path, resolvedNote(r.Path, r.Resolved), wrapperStore).
				fix("keep the secret out of the store (read it from a file outside it at run time, as sops-nix and agenix do), and remove the entry")
			continue
		}
		k.ds.warnf(pos, CodeStoreDenyRead, "deny_read %s%s is a folder in %s, which every user of the machine can read: the entry protects "+
			"nothing there, and on an optimised store (auto-optimise-store) every run of a dynamic program is refused at its start (exit 125, "+
			"\"protected folder inside /nix/store\")", r.Path, resolvedNote(r.Path, r.Resolved), wrapperStore).
			fix("keep the secret outside the store (for home-manager, a file it does not link into the store), and remove the entry")
	}
}
