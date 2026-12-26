// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
)

// exitsAfterMain is set by a program's main, which calls os.Exit with what Main returns. Tests and the rehearsal
// call Main and go on in the same process, so for them it stays false.
var exitsAfterMain atomic.Bool

// ExitsAfterMain tells this package that the process ends once Main returns, so a late copy of an interrupt is
// held to the end instead of ending the process by the default action.
func ExitsAfterMain() { exitsAfterMain.Store(true) }

// exitKeeper is the subscription holdSignalsForExit takes. Nothing reads it: a full channel drops the signal, and
// being subscribed is all that keeps the default action away.
var exitKeeper = make(chan os.Signal, 1)

// holdSignalsForExit is called before a command lets go of its INT and QUIT subscriptions. A group send can reach
// this process after it has let go (the sender was preempted between two deliveries), and with no subscription left
// the copy ended the process with status 130 in place of the exit code it was returning. With the keeper taken first
// there is never an instant with no subscription, and the process ends through os.Exit. Only INT and QUIT are held: a
// TERM (a unit stop, a kill) is the request to end, so a late copy of it ending the process by its default action is
// intended.
func holdSignalsForExit() {
	if exitsAfterMain.Load() {
		signal.Notify(exitKeeper, os.Interrupt, syscall.SIGQUIT)
	}
}
