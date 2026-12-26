// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package doctor

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/startphase"
)

// A timed test build (TEGO_TEST_PHASE_TIMING, startphase.Default) prints each plane rig's programs: "tego-note rig-loaded
// <phase> <id>,<id>..." when a rig is loaded and "tego-note rig-before-load <phase>" when one is about to load. A guest row
// reads the ids against `bpftool link show` and the launcher's descriptors at the agent's first exec, and against what a
// killed launcher leaves. Nothing goes to stdout or the record; a product build has no copy of this file.
func init() {
	if startphase.Default == nil {
		return
	}
	planeRigWatch = func(event, phase string, progs []uint32) {
		ids := make([]string, 0, len(progs))
		for _, id := range progs {
			ids = append(ids, strconv.FormatUint(uint64(id), 10))
		}
		fmt.Fprintf(os.Stderr, "tego-note rig-%s %s %s\n", event, phase, strings.Join(ids, ","))
	}
}
