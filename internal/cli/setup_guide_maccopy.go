// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A project on the Mac reaches Tego's VM as a copy of a folder the person picks on the Mac. The guide runs in the VM and
// cannot see the Mac's files, and the Mac takes no path from it: the guide asks the Mac's tego command, which started it
// and waits beside it (scripts/install.sh, mac_copy_helper), to show the Mac's folder window. They talk through files in
// the VM:
//
//	request   "choose", or "replace": copy the folder just chosen over the one already in the VM
//	response  "ok <folder under home>", "exists <folder under home>", "cancel", "nowindow",
//	          "full <KB the folder needs> <KB free in the VM>" or "error <one line>"
//	progress  "<count> <KB arrived> <window|checking|copying|placing> <folder name>", rewritten while the Mac works
//	stop      the guide no longer listens, and the Mac ends what it does
//
// The Mac command sets TEGO_MAC_COPY=2 only while its helper runs. The value 1 is an older Mac command, which copies
// any path the VM names, so the guide does not use it.

// macCopyRel is the folder, under home, where the guide and the Mac command exchange a copy's request and answer.
const macCopyRel = ".config/tego/mac-copy"

// The waits for the Mac command: a request it does not pick up within macCopyPickup means no helper is listening, and
// one it has picked up is waited for as long as a new sign of life arrives within macCopySilence. The clock is a
// variable for the tests.
var (
	macCopyPickup  = 5 * time.Second
	macCopySilence = 60 * time.Second
	macCopyPoll    = 200 * time.Millisecond
	macCopyNow     = time.Now
	macCopyAfter   = time.After
)

// macCopyLineEvery is how often a screen without animation says how far a copy is.
const macCopyLineEvery = 10 * time.Second

// macCopyOffered reports whether this tego setup can copy a folder from the Mac.
func macCopyOffered(host guideHost) bool {
	return host == hostMac && os.Getenv("TEGO_MAC_COPY") == "2"
}

// macCopyOutdated reports a Mac command from before the folder window.
func macCopyOutdated(host guideHost) bool {
	return host == hostMac && os.Getenv("TEGO_MAC_COPY") == "1"
}

// bringBack is how the work on a project of ~/projects comes back to the Mac: the Mac command's tego copy, which a
// command that offers the folder window has. It is "" for a project elsewhere, which tego copy does not reach.
func bringBack(host guideHost, home, abs string) string {
	if !macCopyOffered(host) || filepath.Dir(abs) != filepath.Join(home, "projects") {
		return ""
	}
	return "type exit, then tego copy " + shellword.Quote(record.Printable(filepath.Base(abs)))
}

// macCopyExists is the Mac command's answer that the folder is already in the VM, under home at Rel.
type macCopyExists struct{ Rel string }

func (e macCopyExists) Error() string { return "~/" + e.Rel + " already exists in Tego's VM" }

// macCopyNot is why nothing came from the Mac, in the words the guide says before it asks for the project again.
// withdraw leaves the Mac's choice out of that question.
type macCopyNot struct {
	why      string
	withdraw bool
}

func (e macCopyNot) Error() string { return e.why }

var (
	errMacCopyGone      = macCopyNot{why: "the tego command on your Mac didn't answer, so nothing was copied. Choose another project", withdraw: true}
	errMacCopyCancelled = macCopyNot{why: "nothing was copied"}
	errMacNoWindow      = macCopyNot{why: "this Mac cannot show a window here. Open Terminal on the Mac itself and run tego setup, or clone the project in Tego's VM (tego shell) and choose My own project.", withdraw: true}
)

// macCopySign is one sign of life of the Mac command: what it is doing, for which folder, and how much has arrived.
type macCopySign struct {
	phase string
	kb    int64
	name  string
}

func parseMacCopySign(s string) (macCopySign, bool) {
	f := strings.SplitN(strings.TrimSuffix(s, "\n"), " ", 4)
	if len(f) != 4 {
		return macCopySign{}, false
	}
	kb, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || kb < 0 {
		return macCopySign{}, false
	}
	return macCopySign{phase: f[2], kb: kb, name: f[3]}, true
}

// words is what the guide shows beside the wait, or "".
func (s macCopySign) words() string {
	switch s.phase {
	case "checking":
		return "Looking at " + record.Printable(s.name)
	case "copying":
		return "Copying " + record.Printable(s.name) + ": " + macSize(s.kb, false)
	}
	return ""
}

// macSize is kb kilobytes in whole MB below 1 GB and in tenths of a GB from there. up rounds a need up, so that it
// never reads as no larger than what is free.
func macSize(kb int64, up bool) string {
	var round int64
	if kb < 1<<20 {
		if up {
			round = 1<<10 - 1
		}
		return fmt.Sprintf("%d MB", (kb+round)>>10)
	}
	if up {
		round = 1<<20 - 1
	}
	tenths := (kb*10 + round) >> 20
	return fmt.Sprintf("%d.%d GB", tenths/10, tenths%10)
}

// projectFromMac has the person choose a folder on the Mac, in the Mac's own window, waits for its copy and says where
// it landed and that it does not stay in sync. A folder already in the VM is replaced only after its question.
func (g *walk) projectFromMac(home string) (string, error) {
	rel, err := g.askMac(home, "choose")
	var exists macCopyExists
	if errors.As(err, &exists) {
		// A copy never lands on a folder already there unasked: the agent's work in it would be lost. No is the default.
		yes, cerr := g.overwrite(exists.Error())
		if cerr != nil {
			return "", cerr
		}
		if !yes {
			abs := filepath.Join(home, exists.Rel)
			g.ok("Using " + record.Printable(tildeHome(abs, home)))
			return abs, nil
		}
		rel, err = g.askMac(home, "replace")
		if errors.As(err, &exists) {
			return "", macCopyNot{why: exists.Error()}
		}
	}
	if err != nil {
		return "", err
	}
	abs := filepath.Join(home, rel)
	g.ok("Copied " + record.Printable(filepath.Base(abs)) + " from your Mac to " + record.Printable(tildeHome(abs, home)) + " in Tego's VM")
	g.detail("Changes you make on your Mac later don't reach the VM.")
	return abs, nil
}

// askMac sends one request to the Mac command and shows what it does until it answers: where to look while the folder
// window is open, then the folder and how much of it has arrived.
func (g *walk) askMac(home, request string) (string, error) {
	var words atomic.Value
	words.Store("")
	var stop func()
	var said string
	var saidAt time.Time
	rel, err := copyFromMac(g.ctx, home, request, func(s macCopySign) {
		if stop == nil {
			if s.phase == "window" {
				g.todo("Choose the folder in the window that opened on your Mac.")
			}
			stop = g.swimSaying(func() string { w, _ := words.Load().(string); return w })
		}
		w := s.words()
		words.Store(w)
		if now := macCopyNow(); g.accessible && w != "" && w != said && now.Sub(saidAt) >= macCopyLineEvery {
			g.detail(w)
			said, saidAt = w, now
		}
	})
	if stop != nil {
		stop()
	}
	return rel, err
}

// copyFromMac hands request to the Mac command and waits for its answer, handing each new sign of life to sign. The
// answer is the copy's folder relative to home, a macCopyExists, or a macCopyNot with what to say.
func copyFromMac(ctx context.Context, home, request string, sign func(macCopySign)) (string, error) {
	dir := filepath.Join(home, macCopyRel)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("preparing the copy: %w", err)
	}
	req, resp, progress := filepath.Join(dir, "request"), filepath.Join(dir, "response"), filepath.Join(dir, "progress")
	// What an earlier request left must not be read as this one's.
	_ = os.Remove(resp)
	_ = os.Remove(progress)
	tmp := req + ".tmp"
	if err := os.WriteFile(tmp, []byte(request+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("preparing the copy: %w", err)
	}
	if err := os.Rename(tmp, req); err != nil {
		return "", fmt.Errorf("preparing the copy: %w", err)
	}
	// end takes the request back and tells a Mac command that still works on it to stop.
	end := func() {
		_ = os.Remove(req)
		_ = os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600) // the Mac command also ends when its guide does
	}
	heard, seen := macCopyNow(), ""
	for {
		if b, err := os.ReadFile(resp); err == nil {
			_ = os.Remove(resp)
			return parseMacCopyAnswer(string(b))
		}
		if b, err := os.ReadFile(progress); err == nil && string(b) != seen {
			seen, heard = string(b), macCopyNow()
			if s, ok := parseMacCopySign(seen); ok {
				sign(s)
			}
		}
		limit := macCopySilence
		if _, err := os.Stat(req); err == nil {
			limit = macCopyPickup
		}
		if macCopyNow().Sub(heard) > limit {
			end()
			return "", errMacCopyGone
		}
		select {
		case <-ctx.Done():
			end()
			return "", ctx.Err()
		case <-macCopyAfter(macCopyPoll):
		}
	}
}

// parseMacCopyAnswer reads the Mac command's answer. A folder it names is one folder of ~/projects: the guide joins it
// to home.
func parseMacCopyAnswer(s string) (string, error) {
	s = strings.TrimSuffix(s, "\n")
	kind, rest, _ := strings.Cut(s, " ")
	switch kind {
	case "ok", "exists":
		name, under := strings.CutPrefix(rest, "projects/")
		if !under || name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			return "", macCopyNot{why: fmt.Sprintf("the Mac's answer named no folder in the VM (%q)", s)}
		}
		if kind == "exists" {
			return "", macCopyExists{Rel: rest}
		}
		return rest, nil
	case "cancel":
		return "", errMacCopyCancelled
	case "nowindow":
		return "", errMacNoWindow
	case "full":
		need, free, _ := strings.Cut(rest, " ")
		n, nerr := strconv.ParseInt(need, 10, 64)
		f, ferr := strconv.ParseInt(free, 10, 64)
		if nerr == nil && ferr == nil && n >= 0 && f >= 0 {
			return "", macCopyNot{why: "that folder is " + macSize(n, true) + " and Tego's VM has " + macSize(f, false) + " free, so nothing was copied"}
		}
	case "error":
		if rest == "" {
			rest = "the copy failed"
		}
		return "", macCopyNot{why: record.Printable(rest)}
	}
	return "", macCopyNot{why: fmt.Sprintf("the Mac's answer was not understood (%q)", s)}
}
