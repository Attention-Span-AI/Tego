// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// maxBootOffsetSecs bounds the seconds of a time namespace's boottime offset that BootOffset believes: 100 years, which
// keeps seconds times 1e9 inside an int64 and is far beyond any offset a person or a container runtime sets.
const maxBootOffsetSecs = 100 * 365 * 24 * 3600

// BootOffset is how far this launcher's CLOCK_BOOTTIME runs ahead of the kernel's boot clock (the clock
// bpf_ktime_get_boot_ns reads, which no time namespace shifts): zero in the initial time namespace and on a kernel with
// no time namespaces, positive when the namespace's clock is ahead, negative when it is behind.
//
// The definition it rests on is time_namespaces(7), "/proc/pid/timens_offsets": "Associated with each time namespace are
// offsets, expressed with respect to the initial time namespace, that define the values of the monotonic and boot-time
// clocks in that namespace." Each line is "<clock-id> <offset-secs> <offset-nanosecs>", and the page's own example shows
// the relation: with "boottime 604800 0" (7 days) CLOCK_BOOTTIME reads 681488.629 in the namespace, where the initial
// namespace's read 76633.544 about a minute earlier (681488.629 - 76633.544 = 604855, the 604800 s offset and that
// minute). So
//
//	CLOCK_BOOTTIME(in this namespace) = CLOCK_BOOTTIME(initial namespace) + offset
//	the kernel's boot instant of a pin read in this namespace = pin - offset
//
// and the offset is secs*1e9 + nsecs, nsecs an unsigned value below 1e9 added to a possibly negative secs, as the kernel
// prints a normalised timespec64 (proc_timens_show_offsets). The sign matters: subtracting where the kernel adds would
// put a block's end the wrong way by twice the offset, so a block could be lifted for longer than the record says.
//
// Every doubt is an error, and an error means "not mapped" to the caller (the block stays in force): an unreadable
// file, a line that does not parse, a field out of range, two boottime lines, none, or a launcher whose children enter
// another time namespace than its own (the file shows the one its children get, and the pins are read in the
// launcher's own; a launcher that exec'd after unshare(CLONE_NEWTIME) is moved into that namespace and cannot be in this
// case, so the check is a defence, not a case a person can reach). A file that is not there is a kernel without time
// namespaces, whose offset is zero, only where /proc/self resolves and has no ns/time either (noTimeNamespaces).
func BootOffset() (time.Duration, error) {
	b, err := os.ReadFile(procSelf + "/timens_offsets")
	if errors.Is(err, os.ErrNotExist) {
		return noTimeNamespaces()
	}
	if err != nil {
		return 0, fmt.Errorf("the launcher's time namespace offsets: %w", err)
	}
	var cur, kids unix.Stat_t
	if err := unix.Stat(procSelf+"/ns/time", &cur); err != nil {
		return 0, fmt.Errorf("the launcher's time namespace: %w", err)
	}
	if err := unix.Stat(procSelf+"/ns/time_for_children", &kids); err != nil {
		return 0, fmt.Errorf("the launcher's children's time namespace: %w", err)
	}
	if cur.Ino != kids.Ino || cur.Dev != kids.Dev {
		return 0, errors.New("the launcher's children enter another time namespace than its own")
	}
	return parseBootOffset(b)
}

// noTimeNamespaces is BootOffset's answer for a timens_offsets file that is not there: offset 0 only where that means a
// kernel without time namespaces, which is when /proc/self itself resolves and has no ns/time either. The file is also
// missing where /proc is not mounted and where the procfs mounted is another pid namespace's, in which this process is
// not visible (/proc/self then dangles): a launcher in a time namespace would be taken to have no offset there, and a
// block would be lifted for as much longer than its record says as the offset is. Any other missing file is an error
// (not mapped).
func noTimeNamespaces() (time.Duration, error) {
	var self unix.Stat_t
	if err := unix.Stat(procSelf, &self); err != nil {
		return 0, fmt.Errorf("the launcher's time namespace offsets are missing and %s does not resolve: %w", procSelf, err)
	}
	var ns unix.Stat_t
	err := unix.Stat(procSelf+"/ns/time", &ns)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("the launcher's time namespace: %w", err)
	}
	return 0, errors.New("the launcher's time namespace offsets are missing though its time namespace is there")
}

// parseBootOffset is the boottime line of a timens_offsets file as a duration; an error for anything but exactly one
// well-formed boottime line.
func parseBootOffset(b []byte) (time.Duration, error) {
	var off time.Duration
	found := false
	for _, line := range bytes.Split(b, []byte("\n")) {
		f := bytes.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			return 0, fmt.Errorf("a line of the launcher's time namespace offsets has %d fields, want 3", len(f))
		}
		// The clock is named (5.6 and later print "boottime") or numbered (CLOCK_BOOTTIME, 7).
		if string(f[0]) != "boottime" && string(f[0]) != strconv.Itoa(unix.CLOCK_BOOTTIME) {
			continue
		}
		if found {
			return 0, errors.New("the launcher's time namespace offsets name the boottime clock twice")
		}
		secs, err := strconv.ParseInt(string(f[1]), 10, 64)
		if err != nil || secs < -maxBootOffsetSecs || secs > maxBootOffsetSecs {
			return 0, fmt.Errorf("the launcher's boottime offset seconds %q are not a number in range", f[1])
		}
		nsecs, err := strconv.ParseUint(string(f[2]), 10, 64)
		if err != nil || nsecs > 999_999_999 {
			return 0, fmt.Errorf("the launcher's boottime offset nanoseconds %q are not a number below 1e9", f[2])
		}
		off = time.Duration(secs)*time.Second + time.Duration(nsecs)
		found = true
	}
	if !found {
		return 0, errors.New("the launcher's time namespace offsets name no boottime clock")
	}
	return off, nil
}
