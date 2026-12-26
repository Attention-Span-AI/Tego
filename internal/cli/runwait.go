// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

const codeStartupWait = "startup-wait"

// codeDiskWait is the code of the note a command prints when a check waits for a slow local disk (contracts.DiskWaitNote).
const codeDiskWait = "disk-wait"

// startupWaitAfter is how long a start is silent before startupWait explains it. A variable so a test that pins a run's
// whole stderr can keep a host that is slow to start from adding the note to it (TestRunLegacyOutput).
var startupWaitAfter = time.Second

// startupWaitSaid, set by a test, is called once the note is written: a test holds a probe until then instead of
// sleeping past startupWaitAfter.
var startupWaitSaid func()

// startupWait explains a slow start without adding output to an ordinary one.
// The owner stops and joins the callback before handing the agent its streams,
// or on any early return, including a panic. It never outlives this run.
func startupWait(ctx context.Context, stderr io.Writer, cmd string, tier backend.Tier) func() {
	// Read before the probe this start makes keeps its own answer, or the first start would never see itself as first.
	firstOfBoot := firstRootStartOfBoot(tier)
	done := make(chan struct{})
	timer := time.AfterFunc(startupWaitAfter, func() {
		defer close(done)
		if ctx.Err() == nil {
			message(stderr, "", 0, 0, "note: "+cmd+": preparing enforcement; "+startupWaitReason(tier, firstOfBoot), codeStartupWait)
			if startupWaitSaid != nil {
				startupWaitSaid()
			}
		}
	})
	var stopped sync.Once
	return func() {
		stopped.Do(func() {
			if !timer.Stop() {
				<-done
			}
		})
	}
}

// rootProbeKept is doctor.RootProbeKeptThisBoot, a variable so a test can say whether the boot's first root start has
// happened.
var rootProbeKept = func() (kept, known bool) {
	uid, _ := config.InvokingUID()
	return doctor.RootProbeKeptThisBoot(uid)
}

// firstRootStartOfBoot reports whether a start at tier is the first root-tier start of this boot: the tier is a root
// tier and /run/tego, emptied by every boot, holds no probe answer yet. When that cannot be read the answer is no, so
// the note never claims a cold start it cannot show.
func firstRootStartOfBoot(tier backend.Tier) bool {
	if tier != backend.TierCgroup && tier != backend.TierBPFLSM {
		return false
	}
	kept, known := rootProbeKept()
	return known && !kept
}

func startupWaitReason(tier backend.Tier, firstOfBoot bool) string {
	if firstOfBoot && (tier == backend.TierCgroup || tier == backend.TierBPFLSM) {
		return "the first root-tier run after a boot checks the kernel and loads programs, which can take ten seconds or more"
	}
	if tier == "" {
		return "this start is taking longer than a second to prepare"
	}
	return fmt.Sprintf("tier %s is taking longer than a second to prepare", tier)
}
