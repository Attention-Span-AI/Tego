// SPDX-License-Identifier: AGPL-3.0-only

package peer

import (
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/whereami"
	"github.com/attention-span-ai/tego/internal/runscope"
)

// TestRefusalDetailSpeaksOfTheContainerInAContainer: a peer refused [peer-cgroupns] because this process is in a cgroup
// namespace of its own and cannot be shown outside every run, or because the gate holds, gets the reason in the words of
// where it runs: in a container, the sentence for "no service manager at the top of the cgroup tree" is the container's,
// not the host's "systemd" one. A host keeps the table's words.
func TestRefusalDetailSpeaksOfTheContainerInAContainer(t *testing.T) {
	const owner = 1000
	ok := Peer{PID: 9, UID: owner, Cgroup: "/user.slice/user-1000.slice/session-1.scope", CgroupNS: 0x20000001}
	notAtTop := func() runscope.Answer { return runscope.Unproven(runscope.CauseInitNotAtRoot, nil) }
	held := func() (runscope.Cause, bool) { return runscope.CauseInitNotAtRoot, true }
	prev := whereami.Here
	t.Cleanup(func() { whereami.Here = prev })
	for _, tc := range []struct {
		name string
		here whereami.Kind
		want bool
	}{{"in a container", whereami.Container, true}, {"on a host", whereami.Host, false}} {
		whereami.Here = func() whereami.Kind { return tc.here }
		// this process in a namespace of its own (not the initial one), not shown outside
		var detail string
		var r *Refusal
		if err := refuse(ok, owner, 0x10000001, nil, notAtTop, held); errors.As(err, &r) {
			detail = r.Detail
		}
		if got := strings.Contains(detail, "this is a container"); got != tc.want || detail == "" {
			t.Errorf("%s: detail %q, container words %t, want %t", tc.name, detail, got, tc.want)
		}
		// the initial namespace, the gate holding
		detail = ""
		if err := refuse(ok, owner, runscope.InitCgroupNS, nil, notAtTop, held); errors.As(err, &r) {
			detail = r.Detail
		}
		if got := strings.Contains(detail, "this is a container"); got != tc.want || detail == "" {
			t.Errorf("%s, the gate holding: detail %q, container words %t, want %t", tc.name, detail, got, tc.want)
		}
	}
}
