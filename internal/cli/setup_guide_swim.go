// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"sync"
	"time"
)

// swim shows a fish swimming with a timer while a long step runs with its output out of sight (an agent's installer,
// a copy from the Mac), so the wait never looks frozen. It is the Mac installer's fish (scripts/install.sh, fish_start),
// drawn on a terminal only. The returned stop ends it and clears its line; call it before anything else is printed.
func (g *walk) swim() (stop func()) { return g.swimSaying(nil) }

// swimSaying is swim with say's words before the timer, in a shorter pond so that the line still fits.
func (g *walk) swimSaying(say func() string) (stop func()) {
	if g.accessible {
		return func() {}
	}
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		start := time.Now()
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		pos, dir := 0, 1
		for {
			width, words, clear := 34, "", ""
			if say != nil {
				clear = "\033[K" // the words change length
				if w := []rune(say()); len(w) > 0 {
					if len(w) > 44 {
						w = append(w[:43], '…')
					}
					width, words = 6, string(w)+"  "
				}
			}
			pos = min(pos, width)
			fish := "><(((º>"
			if dir < 0 {
				fish = "<º)))><"
			}
			s := int(time.Since(start).Seconds())
			fmt.Fprintf(g.out, "\r%s%s%*s%s%*s %s%s%d:%02d%s", clear, colStep, pos, "", fish, width-pos, "", g.dim, words, s/60, s%60, g.offEsc)
			pos += dir
			if pos >= width || pos <= 0 {
				dir = -dir
			}
			select {
			case <-done:
				fmt.Fprint(g.out, "\r\033[K")
				return
			case <-tick.C:
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done); <-finished }) }
}
