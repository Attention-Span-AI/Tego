// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ownerOnlyFirstWriteRunner is firstWriteRunner under the root-only approval floor, whose broker hands a request it
// takes back to the relay with an error, beside the answer it recorded.
func ownerOnlyFirstWriteRunner(t *testing.T) (*runner, string) {
	t.Helper()
	r, dir := firstWriteRunner(t, time.Minute,
		&record.LocalApprovalAuthority{Mode: "owner_only", SHA256: strings.Repeat("ab", 32), AgentUID: 1001})
	r.stopAsk()
	b, err := ask.New(r.dir, ask.Options{Run: string(r.id), UID: uint32(os.Getuid()), Timeout: time.Minute, MaxPending: 1,
		Authorize: r.askPeerAuthorize, Emit: r.emitAsk,
		OwnerOnly: &ask.OwnerOnlyAuthority{AgentUID: 1001, Check: func() error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	r.askBroker = b
	if r.askRelays, err = ask.NewRelayPool(1, time.Minute, r.askRequest, r.emitFirstWrite); err != nil {
		t.Fatal(err)
	}
	return r, dir
}
