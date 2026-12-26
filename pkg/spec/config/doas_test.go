// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"os"
	"os/user"
	"testing"
)

// doas sets DOAS_USER (the invoking account's name) where sudo sets SUDO_UID and SUDO_GID. A name is an account only
// when the passwd database resolves it to a uid and gid that are numbers other than (uid_t)-1; who may adopt it is
// TestDoasLaunchTakesBothIDsFromThePasswdEntry's.
func TestDoasUserBecomesTheInvokingAccount(t *testing.T) {
	byName := func(name string) (*user.User, error) {
		switch name {
		case "alice":
			return &user.User{Username: "alice", Uid: "1000", Gid: "100"}, nil
		case "root":
			return &user.User{Username: "root", Uid: "0", Gid: "0"}, nil
		case "weird":
			return &user.User{Username: "weird", Uid: "4294967295", Gid: "100"}, nil
		case "nogroup":
			return &user.User{Username: "nogroup", Uid: "1001", Gid: "4294967295"}, nil
		}
		return nil, errors.New("unknown user")
	}
	for _, tc := range []struct {
		name     string
		doasUser string
		wantUID  string
		wantGID  string
	}{
		{"an account", "alice", "1000", "100"},
		{"an unknown name", "nobody-here", "", ""},
		{"the no-owner uid is no account", "weird", "", ""},
		{"the no-owner gid is no account", "nogroup", "", ""},
		{"doas to root has no unprivileged account either; the drop refuses it", "root", "0", "0"},
	} {
		uid, gid, ok := doasAccount(tc.doasUser, byName)
		if tc.wantUID == "" {
			if ok {
				t.Errorf("%s: adopted %q %q, want nothing", tc.name, uid, gid)
			}
			continue
		}
		if !ok || uid != tc.wantUID || gid != tc.wantGID {
			t.Errorf("%s: got %q %q %v, want %q %q", tc.name, uid, gid, ok, tc.wantUID, tc.wantGID)
		}
	}
}

func TestAdoptDoasUserSetsTheVariablesTheRestOfTegoReads(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	t.Setenv("DOAS_USER", "")
	// A test process is not root: nothing is adopted, and nothing is changed.
	AdoptDoasUser()
	if got := os.Getenv("SUDO_UID"); got != "" {
		t.Errorf("a process that is not root adopted SUDO_UID=%q", got)
	}
}

// TestDoasLaunchTakesBothIDsFromThePasswdEntry: under doas, SUDO_UID and SUDO_GID end as the uid and primary gid of
// the DOAS_USER account's passwd entry, whatever the caller's environment held; when a SUDO_UID there names another
// account, or DOAS_USER names none, both end unset, so the drop refuses the launch. A process that is not root, root
// of a child user namespace and a launch without DOAS_USER keep their environment.
func TestDoasLaunchTakesBothIDsFromThePasswdEntry(t *testing.T) {
	byName := func(name string) (*user.User, error) {
		switch name {
		case "alice":
			return &user.User{Username: "alice", Uid: "1000", Gid: "100"}, nil
		case "root":
			return &user.User{Username: "root", Uid: "0", Gid: "0"}, nil
		}
		return nil, errors.New("unknown user")
	}
	for _, tc := range []struct {
		name      string
		real      int
		initialNS bool
		env       map[string]string
		wantUID   string
		wantGID   string
	}{
		{"both absent", 0, true, map[string]string{"DOAS_USER": "alice"}, "1000", "100"},
		{"a foreign SUDO_GID", 0, true, map[string]string{"DOAS_USER": "alice", "SUDO_GID": "999"}, "1000", "100"},
		{"the account's SUDO_UID and a foreign SUDO_GID", 0, true, map[string]string{"DOAS_USER": "alice", "SUDO_UID": "1000", "SUDO_GID": "999"}, "1000", "100"},
		{"a foreign SUDO_UID", 0, true, map[string]string{"DOAS_USER": "alice", "SUDO_UID": "1234"}, "", ""},
		{"a foreign SUDO_UID and SUDO_GID", 0, true, map[string]string{"DOAS_USER": "alice", "SUDO_UID": "1234", "SUDO_GID": "999"}, "", ""},
		{"a SUDO_UID that is no number", 0, true, map[string]string{"DOAS_USER": "alice", "SUDO_UID": "x", "SUDO_GID": "999"}, "", ""},
		{"an unknown name with a SUDO_UID", 0, true, map[string]string{"DOAS_USER": "nobody-here", "SUDO_UID": "1234", "SUDO_GID": "999"}, "", ""},
		{"doas to root", 0, true, map[string]string{"DOAS_USER": "root", "SUDO_GID": "999"}, "0", "0"},
		{"not root", 1000, true, map[string]string{"DOAS_USER": "alice", "SUDO_UID": "1234", "SUDO_GID": "999"}, "1234", "999"},
		{"root of a child user namespace", 0, false, map[string]string{"DOAS_USER": "alice", "SUDO_GID": "999"}, "", "999"},
		{"sudo without DOAS_USER", 0, true, map[string]string{"SUDO_UID": "1234", "SUDO_GID": "999"}, "1234", "999"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid, gid, change := doasEnv(tc.real, tc.initialNS, func(k string) string { return tc.env[k] }, byName)
			if !change {
				uid, gid = tc.env["SUDO_UID"], tc.env["SUDO_GID"]
			}
			if uid != tc.wantUID || gid != tc.wantGID {
				t.Errorf("SUDO_UID=%q SUDO_GID=%q after the launch, want %q %q", uid, gid, tc.wantUID, tc.wantGID)
			}
		})
	}
}
