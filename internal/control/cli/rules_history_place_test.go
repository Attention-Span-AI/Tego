// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/whereami"
	"github.com/attention-span-ai/tego/internal/runscope"
)

// TestUndoRefusalSpeaksForTheMachineItIsOn: `tego rules undo` refused a process it could not show to be outside every
// run in the host's words, so a person in a container was told to turn on a service manager at the top of a cgroup
// tree they do not own. It uses the place's words, as the engine's refusals do (whereami.Words): the host's and WSL's
// stay as they were, and a container's says what a container needs.
func TestUndoRefusalSpeaksForTheMachineItIsOn(t *testing.T) {
	a := runscope.Unproven(runscope.CauseInitNotAtRoot, nil)
	words := map[whereami.Kind]string{}
	for _, k := range []whereami.Kind{whereami.Host, whereami.WSL, whereami.Container} {
		was := whereami.Here
		whereami.Here = func() whereami.Kind { return k }
		words[k] = notOutsideWords(a)
		whereami.Here = was
	}
	for k, w := range words {
		if !strings.HasPrefix(w, "tego rules undo: ") {
			t.Errorf("kind %d: the refusal does not name the command: %q", k, w)
		}
	}
	if words[whereami.Host] != "tego rules undo: "+runscope.WhyWith(a, runscope.Words{})+"; until then tego cannot show that this process is outside every tego run, so the undo was refused" {
		t.Errorf("the host's words changed: %q", words[whereami.Host])
	}
	if words[whereami.Container] == words[whereami.Host] {
		t.Errorf("a container is told the host's sentence: %q", words[whereami.Container])
	}
	if strings.Contains(words[whereami.Container], "service manager (systemd) is not at the top") {
		t.Errorf("a container is told to fix the service manager at the top of a cgroup tree: %q", words[whereami.Container])
	}
}
