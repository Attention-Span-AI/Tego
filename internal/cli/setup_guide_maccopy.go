// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A project on the Mac reaches Tego's VM as a copy. The guide runs in the VM and cannot see the Mac's files, so it asks
// the Mac's tego command, which started it and waits beside it (scripts/install.sh, mac_copy_helper), through two files
// in the VM: request holds the path as typed on the Mac; response is "ok <folder under home>" or "error <one line>".
// The Mac command sets TEGO_MAC_COPY=1 only while its helper runs, so the choice is offered only when it can work.

// macCopyRel is the folder, under home, where the guide and the Mac command exchange a copy's request and answer.
const macCopyRel = ".config/tego/mac-copy"

// Waits for the Mac command: a request it does not pick up within macCopyPickup means no helper is listening; a copy
// is allowed macCopyLimit, as a large project crosses the VM's link slowly.
var (
	macCopyPickup = 5 * time.Second
	macCopyLimit  = 30 * time.Minute
	macCopyPoll   = 200 * time.Millisecond
)

// macCopyOffered reports whether this tego start can copy a folder from the Mac.
func macCopyOffered(host guideHost) bool {
	return host == hostMac && os.Getenv("TEGO_MAC_COPY") == "1"
}

// errMacCopyGone is the Mac command not answering: tego start was not started by it, or it stopped.
var errMacCopyGone = errors.New("the tego command on your Mac isn't answering. Run tego start in a Terminal window on your Mac, or choose another project")

// projectFromMac asks for a folder on the Mac, has the Mac command copy it into the VM, and says where it landed and
// that it does not stay in sync. A path the Mac refuses is said in one line, then asked again.
func (g *walk) projectFromMac(home string) (string, error) {
	for {
		typed, err := g.typeText("Path to the project on your Mac", "~/code/my-app", false, func(s string) error {
			if strings.TrimSpace(s) == "" {
				return errors.New("type the folder's path on your Mac, for example ~/code/my-app")
			}
			return nil
		})
		if err != nil {
			return "", err
		}
		g.detail("Copying " + typed + " into Tego's VM...")
		stop := g.swim()
		rel, err := copyFromMac(g.ctx, home, typed)
		stop()
		if errors.Is(err, errMacCopyGone) || g.ctx.Err() != nil {
			return "", err
		}
		if err != nil {
			g.bad(upperFirst(err.Error()))
			continue
		}
		abs := filepath.Join(home, rel)
		g.ok("Copied " + typed + " to " + tildeHome(abs, home) + " in Tego's VM")
		g.detail("Changes you make on your Mac later don't reach the VM. Run tego start again to copy it fresh.")
		return abs, nil
	}
}

// copyFromMac hands typed to the Mac command and waits for its answer: the copy's folder relative to home, or what the
// Mac said was wrong.
func copyFromMac(ctx context.Context, home, typed string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dir := filepath.Join(home, macCopyRel)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("preparing the copy: %w", err)
	}
	req, resp := filepath.Join(dir, "request"), filepath.Join(dir, "response")
	_ = os.Remove(resp) // an answer left from an earlier run must not be read as this one's
	tmp := req + ".tmp"
	if err := os.WriteFile(tmp, []byte(typed+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("preparing the copy: %w", err)
	}
	if err := os.Rename(tmp, req); err != nil {
		return "", fmt.Errorf("preparing the copy: %w", err)
	}
	start := time.Now()
	for {
		if b, err := os.ReadFile(resp); err == nil {
			_ = os.Remove(resp)
			return parseMacCopyAnswer(string(b))
		}
		waited := time.Since(start)
		if _, err := os.Stat(req); err == nil && waited > macCopyPickup || waited > macCopyLimit {
			_ = os.Remove(req)
			return "", errMacCopyGone
		}
		select {
		case <-ctx.Done():
			_ = os.Remove(req)
			return "", ctx.Err()
		case <-time.After(macCopyPoll):
		}
	}
}

// parseMacCopyAnswer reads the Mac command's answer. The folder must stay under home: the guide joins it to home.
func parseMacCopyAnswer(s string) (string, error) {
	s = strings.TrimSpace(s)
	kind, rest, _ := strings.Cut(s, " ")
	switch kind {
	case "ok":
		rel := filepath.Clean(rest)
		if rest == "" || filepath.IsAbs(rel) || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return "", fmt.Errorf("the Mac's answer named no folder in the VM (%q)", s)
		}
		return rel, nil
	case "error":
		if rest == "" {
			rest = "the copy failed"
		}
		return "", errors.New(rest)
	}
	return "", fmt.Errorf("the Mac's answer was not understood (%q)", s)
}
