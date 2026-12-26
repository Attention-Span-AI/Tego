// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/proc"
)

// ErrListenerTraced is a run the fanotify listener would decide while another process traces this one.
var ErrListenerTraced = errors.New("cgroup: tego does not run traced at this level")

// tracedBy is how this run reads whether it is traced: Options.tracer, or the tracer of any thread of this process
// (proc.FS.Tracer).
func (o Options) tracedBy() func() (tracer, tid int, err error) {
	if o.tracer != nil {
		return o.tracer
	}
	return func() (int, int, error) { return proc.New().Tracer(os.Getpid()) }
}

// listenerTraced refuses a listener run while a tracer holds a thread of this process (§6 E40). The listener answers
// the kernel for every open and exec on its marked mounts, any process's, and a tracer stops the listener's threads
// when it likes: strace at each system call, a debugger at once. An open the tracer itself then needs waits on the
// thread it stopped: strace asks sock_diag about a socket, the kernel loads the diag module through modprobe,
// modprobe's exec on / waits for the listener and the listener for strace, and so does every open on / of the
// machine. A refused run has started and marked nothing; a tracer that attaches once the marks are placed is E40's
// residual. A failed read refuses too. TracerPid names only a tracer this pid namespace can see.
//
// mounts is a path on each mount the listener marks (policy.mounts), which the refusal names.
func listenerTraced(tracedBy func() (tracer, tid int, err error), mounts []string) error {
	tracer, tid, err := tracedBy()
	held := strings.Join(mounts, ", ")
	if err != nil {
		return fmt.Errorf("%w: whether a tracer holds it could not be read (%w), and at tier cgroup without a decision "+
			"plane tego answers the kernel for every open on each mount that holds %s, so it does not run where it "+
			"cannot tell", ErrListenerTraced, err, held)
	}
	if tracer == 0 {
		return nil
	}
	return fmt.Errorf("%w: process %d traces its thread %d, and at tier cgroup without a decision plane tego answers the "+
		"kernel for every open and exec on each mount that holds %s, the whole machine's; a tracer that stops tego "+
		"stops them all until it lets tego go. Run tego untraced and trace the agent in the run instead "+
		"(tego run ... -- strace -f <command>), or run at tier landlock (tier: landlock in the contract, or "+
		"--tier landlock where nothing pins a tier)", ErrListenerTraced, tracer, tid, held)
}
