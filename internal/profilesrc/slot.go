// SPDX-License-Identifier: AGPL-3.0-only

package profilesrc

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// Source makes the profile source of a machine config, whose profiles: is set, for the account whose files are trusted.
type Source func(m *config.Machine, uid int) agent.ProfileSource

// slot is empty until SetSlot fills it.
var slot struct {
	prefix string
	source Source
}

// SetSlot fills the one slot of Chain for a source in a package of its own, which is asked for the names that
// begin with prefix and for no other. It is called from an init. The source is asked before the
// profiles directory; a name it answers with os.ErrNotExist is read there, as where nothing fills the slot. SetSlot
// panics when the slot is taken.
func SetSlot(prefix string, source Source) {
	if prefix == "" || source == nil || slot.source != nil {
		panic("profilesrc: SetSlot: no prefix, no source, or a second one")
	}
	slot.prefix, slot.source = prefix, source
}

// slotNames is a source of the slot, asked for names under its prefix alone.
type slotNames struct {
	agent.ProfileSource
	prefix string
}

func (s slotNames) Resolve(name string) (string, []byte, error) {
	if !strings.HasPrefix(name, s.prefix) {
		return "", nil, fmt.Errorf("profile %q: %w", name, os.ErrNotExist)
	}
	return s.ProfileSource.Resolve(name)
}

// ResolveFor implements agent.AskedProfileSource. A source that does not want to know who asks is asked plainly.
func (s slotNames) ResolveFor(ctx context.Context, who agent.Asker, name string, max int64) (string, []byte, error) {
	if asked, ok := s.ProfileSource.(agent.AskedProfileSource); ok && strings.HasPrefix(name, s.prefix) {
		return asked.ResolveFor(ctx, who, name, max)
	}
	return s.Resolve(name)
}
