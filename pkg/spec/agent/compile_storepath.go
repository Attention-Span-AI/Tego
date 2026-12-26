// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"regexp"
	"strconv"
)

// nixStoreDir is the Nix store. A variable so a test can name a directory of its own.
var nixStoreDir = "/nix/store"

// storePathPattern is a path into the Nix store: /nix/store/, the 32 characters of the build's hash, and the dash that
// starts its name. The hash names one exact build.
var storePathPattern = regexp.MustCompile(`/nix/store/[0-9a-z]{32}-`)

// storePathWarnings is the warning on an entry that names a build in /nix/store instead of a program. It works today
// and stops working at the next system update or garbage collection, when the path no longer exists or names the old
// build; an exec entry then refuses the program, a deny entry stops denying. It is a warning, not a note: a note
// (Diagnostic.Informational) says how a rule applies, and this one says the rule will stop applying, which `tego run`
// should print and not hide behind -v. Both a program's name and its path under /run/current-system/sw/bin survive a
// system update.
func (k *compiler) storePathWarnings() {
	check := func(key string, entries []string) {
		for i, e := range entries {
			if !storePathPattern.MatchString(e) {
				continue
			}
			k.ds.warnf(k.pos(key+"."+strconv.Itoa(i)), CodeStorePath, "%s entry %q names one build in /nix/store: the path changes at "+
				"the next system update or garbage collection, and from then on the entry matches nothing; write the program's name (python3, git), "+
				"or its path under /run/current-system/sw/bin/, which an update keeps", key, e).
				fix("write the program's name (python3, git) or its path under /run/current-system/sw/bin, which an update keeps")
		}
	}
	if len(k.c.Command) > 0 {
		check("command", k.c.Command[:1])
	}
	for i, s := range k.c.MCP {
		if len(s.Command) > 0 {
			check("mcp."+strconv.Itoa(i)+".command", s.Command[:1])
		}
	}
	if k.c.Exec != nil {
		allow := k.c.Exec.Allow
		if k.written != nil && k.written.Exec != nil {
			// The fence's exec entries joined the copy's list (compileLive): they are read as written below, with words
			// true for a fence.
			allow = allow[:min(len(allow), len(k.written.Exec.Allow))]
		}
		check("exec.allow", allow)
	}
	if k.written != nil && k.written.Live != nil && k.written.Live.Fence != nil {
		k.fenceStoreWarnings(k.written.Live.Fence.Exec, "live.fence.exec")
	}
	if k.c.FS != nil {
		check("fs.write", k.c.FS.Write)
		check("fs.ask", k.c.FS.Ask)
		check("fs.deny_read", k.c.FS.DenyRead)
		check("fs.ask_read", k.c.FS.AskRead)
		check("fs.deny_write", k.c.FS.DenyWrite)
		check("fs.watch", k.c.FS.Watch)
	}
}
