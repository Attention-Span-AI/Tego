// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"testing"
)

// TestMain keeps the host's own Rust core tools (Ubuntu's /usr/lib/cargo/bin/coreutils) out of compile's notes in these
// tests, so a test's diagnostics do not depend on the machine; the tests of that note name their own folder.
func TestMain(m *testing.M) {
	uutilsPackagedDirs = nil
	os.Exit(m.Run())
}
