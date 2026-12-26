// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"path/filepath"
	"strconv"

	"github.com/attention-span-ai/tego/internal/ledger"
)

func init() { ledger.OtherOwnerWords = rootRunWords }

// rootRunWords is the one sentence every command says about a run that belongs to root: a root-tier run (sudo tego run)
// owns its run folder while it lives, and keeps it if its launcher is lost (a power cut), because a root launcher hands
// the folder to the invoking user only when the run ends (ADR 0042, rootrun.go). The user's own tego may not read it and
// never writes it. The sentence names the command that reads it (as root) and the one that puts it right when the run
// was lost: a root pass of tego gc ends it as orphaned, which hands the folder back, as the next root-tier start does.
// A command that cannot be named for sudo (sudoSelf) says why instead of a command.
func rootRunWords(e *ledger.OtherOwnerError) string {
	id := filepath.Base(e.Dir)
	read, why := sudoSelf("session show " + id)
	whose, what := "root's run (a root-tier run, going now or lost; its folder stays root's until it ends)", "root"
	if e.UID != 0 {
		whose, what = "uid "+strconv.Itoa(e.UID)+"'s run, not yours", "root"
	}
	if why != "" {
		return id + " is " + whose + ": read it as " + what + ": " + why
	}
	end, _ := sudoSelf("gc")
	return id + " is " + whose + ". Read it with: " + read + ". If its launcher was lost, this ends it and gives the folder back to you: " + end
}
