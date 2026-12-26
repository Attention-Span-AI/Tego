// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"errors"
	"strings"
	"testing"

	ebpfbindings "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestBuildHashNamesTheOneRemedy: a binary without the objects that reaches Prepare names backend.NotBuiltFix, the
// remedy internal/runtime/enforce.Buildable and so `tego doctor` give for the same condition.
func TestBuildHashNamesTheOneRemedy(t *testing.T) {
	if ebpfbindings.Available() {
		t.Skip("this test binary embeds the objects; the refusal is an untagged build's")
	}
	_, err := New(Options{}).buildHash()
	if !errors.Is(err, ErrProgramLoad) || !strings.Contains(err.Error(), backend.NotBuiltFix()) {
		t.Errorf("buildHash without the objects: %v, want ErrProgramLoad naming %q", err, backend.NotBuiltFix())
	}
}
