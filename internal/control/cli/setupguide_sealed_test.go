// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/handoff"
)

// sealedRole makes this test binary the dashboard's process of TestSealedDashboardNamesTheTegoThatHandedOff.
const sealedRole = "TEGO_TEST_SEALED_CONTROL"

// sealedControlMain prints what the Overview's guide is given in this process.
func sealedControlMain() int {
	self, _ := os.Executable()
	in := guideInputs(nil, "", "")(context.Background())
	fmt.Printf("self=%q\nexe=%q\nbuild=%q\n", self, in.Exe, in.Build)
	return 0
}

// sealedImage is this test binary in a memfd, as a handoff runs tego-control: the process of it names no folder.
func sealedImage(t *testing.T) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate(handoff.Name, unix.MFD_CLOEXEC|unix.MFD_EXEC)
	if errors.Is(err, unix.EINVAL) { // a kernel before 6.3 has no MFD_EXEC
		fd, err = unix.MemfdCreate(handoff.Name, unix.MFD_CLOEXEC)
	}
	if err != nil {
		t.Fatal(err)
	}
	mem := os.NewFile(uintptr(fd), handoff.Name)
	t.Cleanup(func() { _ = mem.Close() })
	src, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	if _, err := io.Copy(mem, src); err != nil {
		t.Fatal(err)
	}
	return mem
}
