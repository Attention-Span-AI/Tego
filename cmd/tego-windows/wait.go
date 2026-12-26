// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// The waits between the typed command and the open page. A busy computer takes as long as it takes, so no time ends
// one: the program waited for answers or ends, or the person presses Ctrl-C. This file holds them apart from Windows'
// own calls, so they are tested on Linux.

// sayAfter is how long a wait is silent before it says what it waits for and that Ctrl-C leaves it.
const sayAfter = 5 * time.Second

const (
	linuxStillStarting     = "Tego's Linux is still starting; a busy computer takes longer. Ctrl-C leaves it."
	dashboardStillOpening  = "The dashboard's connection to your browser is still starting; a busy computer takes longer. Ctrl-C leaves it."
	dashboardLeftOpenWords = "Stopped. The dashboard may still run in Tego's Linux. To open it, type: tego dashboard. To stop it, type: tego dashboard --stop"
)

// errLeft is a wait the person left with Ctrl-C.
var errLeft = errors.New("stopped with Ctrl-C")

var waitAfter = time.After // the tests' clock

// await returns the one answer, or errLeft on Ctrl-C. A wait longer than sayAfter prints words once.
func await[T any](answer <-chan T, interrupts <-chan os.Signal, say io.Writer, words string) (T, error) {
	long := waitAfter(sayAfter)
	for {
		select {
		case a := <-answer:
			return a, nil
		case <-interrupts:
			var none T
			return none, errLeft
		case <-long:
			long = nil
			_, _ = fmt.Fprintln(say, words)
		}
	}
}

// whileStarterWaits calls end when starter, the pipe held by the command that started this relay, closes before ready
// is called: that command was left or its window closed, and nobody waits for the relay.
func whileStarterWaits(starter io.Reader, end func()) (ready func()) {
	var mu sync.Mutex
	up := false
	go func() {
		_, _ = io.Copy(io.Discard, starter)
		mu.Lock()
		defer mu.Unlock()
		if !up {
			end()
		}
	}()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		up = true
	}
}
