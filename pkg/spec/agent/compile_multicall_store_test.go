// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMulticallNoteSkipsStoreLinks: on an optimised Nix store every program has a second link (the optimiser's), and the
// exec-multicall note for "a file with several names" does not say so of a program that has one name; off the store it
// still does.
func TestMulticallNoteSkipsStoreLinks(t *testing.T) {
	h := newNixHost(t)
	jq := h.file("c6jla31hdxqnyqsjqjaapic672frynyz-jq-1.8.2-bin/bin/jq", string(elf64("", 2)))
	h.link("jq", jq)
	if err := os.Link(jq, filepath.Join(h.f.root, "optimised-link")); err != nil {
		t.Fatal(err)
	}
	_, ds := h.compile(t, contractAllow("bash", "jq"))
	for _, d := range ds {
		if d.Code == CodeExecMulticall {
			t.Errorf("a store program with two links drew the multi-call note: %s", d.Message)
		}
	}
}
