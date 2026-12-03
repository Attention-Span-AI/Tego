// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"sync"
	"time"
)

// swim shows a fish swimming with a timer while a long step runs with its output out of sight (an agent's installer,
// a copy from the Mac), so the wait never looks frozen. It is the Mac installer's fish (scripts/install.sh, fish_start),
// drawn on a terminal only. The returned stop ends it and clears its line; call it before anything else is printed.
func (g *walk) swim() (stop func()) {
	if g.accessible {
		return func() {}
	}
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		start := time.Now()
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		const width = 34
		pos, dir := 0, 1
		for {
			fish := "><(((º>"
			if dir < 0 {
				fish = "<º)))><"
			}
			s := int(time.Since(start).Seconds())
			fmt.Fprintf(g.out, "\r%s%*s%s%*s %s%d:%02d%s", colStep, pos, "", fish, width-pos, "", g.dim, s/60, s%60, g.offEsc)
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
