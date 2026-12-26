// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"os/user"
	"strconv"
)

// AdoptDoasUser makes the account doas names the invoking account, in the variables the rest of Tego reads for sudo.
// doas sets DOAS_USER, the invoking account's name, and neither SUDO_UID nor SUDO_GID; with this called first in the
// program, InvokingUID, the drop of a root launch and the records see the same account they see under sudo.
//
// Only the real uid 0 of the initial user namespace adopts, as only it trusts SUDO_UID (InvokingUID). Under doas a
// SUDO_UID or SUDO_GID already in the environment came from the caller (a keepenv or setenv rule), so neither is ever
// kept: both are set from DOAS_USER's passwd entry. When a SUDO_UID there names another account, or DOAS_USER names
// none, both are removed, and the drop refuses the launch as it refuses one that names no account.
func AdoptDoasUser() {
	if os.Getuid() != 0 || os.Getenv("DOAS_USER") == "" {
		return
	}
	uid, gid, change := doasEnv(os.Getuid(), InitialUserNamespace(), os.Getenv, LookupPasswdName)
	if !change {
		return
	}
	// Setenv and Unsetenv fail only for an invalid name, and these two are fixed.
	if uid == "" {
		_ = os.Unsetenv("SUDO_UID")
		_ = os.Unsetenv("SUDO_GID")
		return
	}
	_ = os.Setenv("SUDO_UID", uid)
	_ = os.Setenv("SUDO_GID", gid)
}

// doasEnv is what AdoptDoasUser makes of SUDO_UID and SUDO_GID, read through getenv: change is false when they stay
// as they are, and true with both values empty when both are removed.
func doasEnv(realUID int, initialNS bool, getenv func(string) string, byName func(string) (*user.User, error)) (uid, gid string, change bool) {
	doasUser := getenv("DOAS_USER")
	if doasUser == "" || realUID != 0 || !initialNS {
		return "", "", false
	}
	uid, gid, ok := doasAccount(doasUser, byName)
	if !ok {
		return "", "", true
	}
	if set := getenv("SUDO_UID"); set != "" && set != uid {
		return "", "", true
	}
	return uid, gid, true
}

// doasAccount is the uid and primary gid of the account doasUser names, as decimal strings, when byName resolves the
// name to a uid and gid that are numbers other than (uid_t)-1.
func doasAccount(doasUser string, byName func(string) (*user.User, error)) (uid, gid string, ok bool) {
	u, err := byName(doasUser)
	if err != nil || u == nil {
		return "", "", false
	}
	for _, id := range []string{u.Uid, u.Gid} {
		if n, err := strconv.ParseUint(id, 10, 32); err != nil || n == 0xffffffff {
			return "", "", false
		}
	}
	return u.Uid, u.Gid, true
}
