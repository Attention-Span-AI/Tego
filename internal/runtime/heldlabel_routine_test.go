// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"errors"
	"io/fs"
	"testing"
)

// TestHeldLabelRoutine: the held-label note asks nothing of the person only where the labels can be compared. Where
// held opens will be refused, or a risk was accepted, it is no routine note.
func TestHeldLabelRoutine(t *testing.T) {
	unread := errors.New("unread")
	root := []byte("0\n")
	for _, tc := range []struct {
		name               string
		lsm                string
		err, tomoyo, level error
		assume             bool
		depth              []byte
		want               bool
	}{
		{name: "AppArmor", lsm: "capability,apparmor", depth: root, want: true},
		{name: "SELinux", lsm: "capability,selinux", want: true},
		{name: "list unread", lsm: "", err: unread},
		{name: "Smack", lsm: "capability,smack"},
		{name: "TOMOYO refuses", lsm: "apparmor,tomoyo", tomoyo: unread, depth: root},
		{name: "depth unreadable", lsm: "apparmor", level: fs.ErrPermission},
		{name: "below the root namespace", lsm: "apparmor", depth: []byte("1\n")},
		{name: "risk accepted", lsm: "apparmor", assume: true},
	} {
		if got := heldLabelRoutine([]byte(tc.lsm), tc.err, tc.tomoyo, tc.assume, tc.depth, tc.level); got != tc.want {
			t.Errorf("%s: routine %v, want %v", tc.name, got, tc.want)
		}
	}
}
