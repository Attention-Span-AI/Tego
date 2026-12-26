// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/testutil"
)

const guideSessionHelperEnv = "TEGO_TEST_GUIDE_SESSION"

// guideSessionHelper is the guide while an agent's session has its terminal: a session that takes keys one by one, reads
// one line and ends with status 3. The guide ends it after a while, so that a failed test leaves neither behind.
func guideSessionHelper() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	err := runOnTerminal(ctx, proc.Command("/bin/sh", "-c", `stty -icanon -echo
echo "[session starts]"
read -r line
echo "[session read $line, $(stty -a | grep -o -- '-*icanon')]"
exit 3`))
	cancel()
	fmt.Printf("[guide: %v]\n", err)
	os.Exit(0)
}

// What the guide says after a program it started stands below what is on the screen: one line further down, for the fresh
// line the reset gives.
func TestTheGuidesResetKeepsTheCursorsPlace(t *testing.T) {
	const three = "one\r\ntwo\r\nthree\r\n"
	for name, before := range map[string]string{
		"a program on the main screen":      three,
		"a program on the alternate screen": three + "\x1b[?1049hfull\r\nscreen",
	} {
		if line, column := testutil.CursorAfter(before + guideTerminalReset); line != 4 || column != 0 {
			t.Errorf("%s: the cursor is at line %d, column %d after the reset; want line 4, column 0", name, line, column)
		}
	}
}

// Ctrl-Z in the session the guide started: the shell the guide was typed in gives its prompt, with its own terminal modes,
// and fg brings the session back with the modes it had. With no such shell, as under the Mac's and the Windows command,
// the session goes on.
func TestCtrlZInTheSessionTheGuideStarted(t *testing.T) {
	const back = "[session read hello, -icanon]"
	for _, tc := range []struct {
		name  string
		argv  []string
		steps []guidePTYStep // the text to wait for, the keys then typed
		end   []string
	}{
		{"typed in a shell",
			[]string{"/bin/bash", "--norc", "--noprofile", "-c", `set -m
"$1"
echo "[shell: $?, $(stty -a | grep -o -- '-*icanon')]"
fg
echo "[shell: $?]"`, "bash", os.Args[0]},
			[]guidePTYStep{{"[session starts]", "\x1a"}, {"[shell: 148, icanon]", "hello\n"}},
			[]string{back, "[guide: exit status 3]", "[shell: 0]"}},
		{"no shell waits for it",
			[]string{os.Args[0]},
			[]guidePTYStep{{"[session starts]", "\x1ahello\n"}},
			[]string{back, "[guide: exit status 3]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			master, slave := scopePTY(t)
			var screen lockedBuffer
			go func() { _, _ = io.Copy(&screen, master) }()
			c := exec.Command(tc.argv[0], tc.argv[1:]...)
			c.Env = append(os.Environ(), guideSessionHelperEnv+"=1", "TERM=dumb")
			c.Stdin, c.Stdout, c.Stderr = slave, slave, slave
			c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
			shows := func(want string) {
				t.Helper()
				testutil.EventuallyErr(t, func() error {
					if got := screen.String(); !strings.Contains(got, want) {
						return fmt.Errorf("the screen shows:\n%s", got)
					}
					return nil
				}, want)
			}
			for _, step := range tc.steps {
				shows(step.prompt)
				if _, err := master.WriteString(step.keys); err != nil {
					t.Fatal(err)
				}
			}
			for _, want := range tc.end {
				shows(want)
			}
		})
	}
}
