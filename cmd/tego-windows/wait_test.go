// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestAWaitEndsWithItsAnswerNotWithTime: hours on the test's clock end nothing and print one line; the answer that then
// comes is taken, and Ctrl-C leaves a wait nothing answers.
func TestAWaitEndsWithItsAnswerNotWithTime(t *testing.T) {
	hours := make(chan time.Time, 1)
	var asked []time.Duration
	waitAfter = func(d time.Duration) <-chan time.Time { asked = append(asked, d); return hours }
	t.Cleanup(func() { waitAfter = time.After })

	answer := make(chan string)
	said := make(chan string, 2)
	hours <- time.Now().Add(9 * time.Hour)
	go func() { <-said; answer <- "READY" }() // only once the wait has said its line
	if got, err := await(answer, nil, lineWriter(said), linuxStillStarting); err != nil || got != "READY" {
		t.Fatalf("got %q, %v", got, err)
	}
	if len(asked) != 1 || asked[0] != sayAfter {
		t.Fatalf("the clock was asked for %v: a wait has no limit", asked)
	}

	interrupts := make(chan os.Signal, 1)
	hours <- time.Now()
	go func() { <-said; interrupts <- os.Interrupt }()
	if _, err := await(answer, interrupts, lineWriter(said), linuxStillStarting); !errors.Is(err, errLeft) {
		t.Fatalf("Ctrl-C did not leave the wait: %v", err)
	}
	for _, words := range []string{linuxStillStarting, dashboardStillOpening} {
		if !strings.Contains(words, "Ctrl-C leaves it") {
			t.Errorf("%q does not say how to leave", words)
		}
	}
}

type lineWriter chan string

func (w lineWriter) Write(p []byte) (int, error) { w <- string(p); return len(p), nil }

// TestARelayEndsWithTheCommandThatStartedIt: a relay that is not ready ends when its starter's pipe closes, and one that
// is ready stays.
func TestARelayEndsWithTheCommandThatStartedIt(t *testing.T) {
	for _, isReady := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r, w := io.Pipe()
			ended := false
			ready := whileStarterWaits(r, func() { ended = true })
			if isReady {
				ready()
			}
			synctest.Wait()
			if ended {
				t.Errorf("ready %v: the relay was ended while its starter held the pipe", isReady)
			}
			_ = w.Close()
			synctest.Wait() // the reader has seen the end
			if ended == isReady {
				t.Errorf("ready %v: the pipe closed, ended %v", isReady, ended)
			}
		})
	}
}
