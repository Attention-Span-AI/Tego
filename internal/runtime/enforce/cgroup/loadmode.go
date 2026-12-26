// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"os"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/hoststate"
)

// The mode a launcher loaded a build's programs in is left beside the build's lock, bpf-<hash>.load in /run/tego
// (ADR 0034), one record: "serial" or "parallel<N>" with N the threads. `tego doctor` reads it, so the line it prints
// about a build says how that build came to be in the kernel and not only what the machine's bpf.load says now. It
// is written by a launcher that loaded something (a launcher that adopted everything writes nothing), holding the
// build lock shared like every launcher, so the last loader's word stays; a build removed by its last launcher or a
// sweep loses it with the rest of the build's state (removeStaleState names it by its hash). A mode that cannot be
// written or read is no failure: doctor says nothing of it.

// loadModeFile is the name of build hash's mode file.
func loadModeFile(hash string) string { return "bpf-" + hash + ".load" }

// loadModeSize is the size of the mode file's one record: the word, padded with blanks to 16 bytes and ended by a
// newline. Every writer writes all of it in one write(2) at offset 0, and the file is never truncated, so two launchers
// that write at once leave one whole record or the other, never a mixture ("serial" over "parallel4" once left
// "serial\nl4\n" and doctor read nothing).
// A reader is not ordered against a writer in flight: it can open the file between the create and the write and find it
// empty, or read while a write is half copied and find the end of one record on the start of another. Either reads as
// no mode recorded (the next read finds the record); the record the writers leave at rest is whole.
const loadModeSize = 16

// writeLoadMode records that the launcher loaded build hash with threads threads (1 is serial).
func writeLoadMode(d *hoststate.Dir, hash string, threads int) error {
	f, err := d.OpenFile(loadModeFile(hash), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	word := loadModeWord(threads)
	rec := []byte(word + strings.Repeat(" ", loadModeSize-1-len(word)) + "\n")
	_, werr := f.WriteAt(rec, 0)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// loadModeWord is the word of a load on threads threads: "serial" or "parallel<N>".
func loadModeWord(threads int) string {
	if threads > 1 {
		return "parallel" + strconv.Itoa(threads)
	}
	return "serial"
}

// readLoadMode is the threads build hash was last loaded with (1 for serial) and whether a mode was recorded.
func readLoadMode(d *hoststate.Dir, hash string) (threads int, ok bool) {
	f, err := d.OpenFile(loadModeFile(hash), os.O_RDONLY, 0)
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	var b [loadModeSize]byte
	n, _ := f.ReadAt(b[:], 0)
	word := strings.TrimSpace(string(b[:n]))
	if word == "serial" {
		return 1, true
	}
	if rest, found := strings.CutPrefix(word, "parallel"); found {
		if n, err := strconv.Atoi(rest); err == nil && n > 1 && n <= maxLoadThreads {
			return n, true
		}
	}
	return 0, false
}
