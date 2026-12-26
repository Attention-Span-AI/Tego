// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// WarmOutcome is what Warm did.
type WarmOutcome string

const (
	// WarmAlready: a valid machine answer was already kept for this boot and this binary; nothing was probed.
	WarmAlready WarmOutcome = "already"
	// WarmDone: the kernel was probed and the machine answer is now kept.
	WarmDone WarmOutcome = "done"
	// WarmNothing: this machine runs no root tier (no cgroup or BPF LSM tier), so a run never reads a machine answer.
	WarmNothing WarmOutcome = "nothing"
	// WarmNotShared: this process holds less than a root run does (a capability bound, a seccomp filter, another
	// namespace), so an answer it kept would be filed under a key no run reads. Nothing was probed.
	WarmNotShared WarmOutcome = "not-shared"
	// WarmNotKept: a root tier is available, yet no answer was kept (a probe row failed, or a setting that is part of
	// the key changed while the probe ran). The next root run probes as it always did.
	WarmNotKept WarmOutcome = "not-kept"
)

// WarmResult is what Warm found.
type WarmResult struct {
	Outcome WarmOutcome
	// Answer is the machine answer as read after the probe (before it, for WarmAlready).
	Answer MachineAnswer
	// Took is how long the probe ran; zero for WarmAlready.
	Took time.Duration
}

// warmer holds what Warm reads and runs, so a test gives it a machine of its own.
type warmer struct {
	read  func() MachineAnswer
	probe func(ctx context.Context) (*Report, error)
}

// Warm does the machine half of a root run's probe ahead of the first run: it probes the kernel the way `tego doctor`
// does and keeps the machine answer where every root run of this binary on this boot reads it. It keeps no more than
// doctor does and trusts nothing it keeps: a run reads the answer only when its own key (boot, kernel, security-module
// list, lockdown, JIT, ftrace and livepatch settings, the binary's content, its capabilities and namespaces) equals the
// answer's, so a change of the machine since, or another build of tego, is a miss and the run probes as before.
// The caller has checked that it is root of the initial user namespace.
func Warm(ctx context.Context, m *config.Machine) (WarmResult, error) {
	uid, _ := config.InvokingUID()
	return warmer{
		read:  func() MachineAnswer { return ReadMachineAnswerNow(uid) },
		probe: func(ctx context.Context) (*Report, error) { return Run(ctx, m, "") },
	}.warm(ctx)
}

// ReadMachineAnswerNow is ReadMachineAnswer for the running kernel: what tego doctor reads before its own probe keeps
// an answer, to say whether the machine was warm when the check began.
func ReadMachineAnswerNow(uid int) MachineAnswer { return ReadMachineAnswer(kernelRelease(), uid) }

// kernelRelease is the running kernel's release, "" when uname(2) fails (the key is then unreadable and nothing is kept).
func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

func (w warmer) warm(ctx context.Context) (WarmResult, error) {
	a := w.read()
	switch {
	case a.Present:
		return WarmResult{Outcome: WarmAlready, Answer: a}, nil
	case !a.Shared:
		return WarmResult{Outcome: WarmNotShared, Answer: a}, nil
	}
	start := time.Now()
	rep, err := w.probe(ctx)
	if err != nil {
		return WarmResult{}, err
	}
	res := WarmResult{Answer: w.read(), Took: time.Since(start)}
	switch {
	case res.Answer.Present:
		res.Outcome = WarmDone
	case rep.Tier == "" || !backend.TierCgroup.AtOrBelow(rep.Tier):
		res.Outcome = WarmNothing
	default:
		res.Outcome = WarmNotKept
	}
	return res, nil
}
