// SPDX-License-Identifier: AGPL-3.0-only

package doctor

// RootProbeKeptThisBoot reports whether the machine half of the run-probe answer for this process is already kept in
// /run/tego, which is tmpfs and so empty after every boot: the first root-tier start of a boot finds none and probes
// the kernel in full. known is false when this process cannot say (it is not root, or holds no shared answer): the
// caller then makes no claim either way. uid is the invoking user, as for tego doctor's own line.
func RootProbeKeptThisBoot(uid int) (kept, known bool) {
	return probeKeptFrom(ReadMachineAnswerNow(uid))
}

func probeKeptFrom(a MachineAnswer) (kept, known bool) {
	if !a.Readable || !a.Shared {
		return false, false
	}
	return a.Present, true
}
