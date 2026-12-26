// SPDX-License-Identifier: AGPL-3.0-only

package conformance

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestProbeOpFailsWithoutTego: outside any run a probe's socket can send, so the probe-udp op must fail and say what
// arrived. An op that passed here could not tell a socket that was shut from one that was not.
func TestProbeOpFailsWithoutTego(t *testing.T) {
	path := filepath.Join(t.TempDir(), "script.json")
	data, err := json.Marshal([]script{{ID: "probe", Op: OpProbeUDP, Addr: "127.0.0.9:9", Dest: "127.0.0.1:4433"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(buildActor(t), "run", path)
	cmd.Env = []string{}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("actor: %v", err)
	}
	if !strings.Contains(string(out), `"ok":false`) || !strings.Contains(string(out), "a fresh socket: the address no entry names got") {
		t.Errorf("the op outside a run answered %s, want a failure that names the datagram", out)
	}
}
