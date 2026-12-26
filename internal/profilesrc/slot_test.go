// SPDX-License-Identifier: AGPL-3.0-only

package profilesrc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// slotSource answers as answer says and keeps the names it was asked for.
type slotSource struct {
	names  *[]string
	answer func(who agent.Asker, name string) ([]byte, error)
}

func (s slotSource) Resolve(name string) (string, []byte, error) {
	return "", nil, errors.New(name + " asked for without a contract")
}

func (s slotSource) ResolveFor(_ context.Context, who agent.Asker, name string, _ int64) (string, []byte, error) {
	*s.names = append(*s.names, name)
	data, err := s.answer(who, name)
	return "slot/" + name, data, err
}

// fill fills the slot for one test.
func fill(t *testing.T, f Source) {
	t.Helper()
	SetSlot(mine, f)
	t.Cleanup(func() { slot.prefix, slot.source = "", nil })
}

// mine opens the names of the tests' source.
const mine = "mine/"

func machineWith(t *testing.T, files map[string]string) (*config.Machine, string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "profiles")
	for name, text := range files {
		p := filepath.Join(root, name+".yaml")
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	m := config.Builtin()
	m.Profiles.Value = root
	contract := filepath.Join(dir, "agent.yaml")
	return m, contract
}

func loadExtending(m *config.Machine, contract, extends string) (*agent.Contract, error) {
	c, _, err := agent.LoadBytes(contract, []byte("version: 0\nname: t\nextends: "+extends+"\ncommand: [\"sh\"]\n"), Chain(m, config.CallerContext{UID: os.Getuid()}))
	return c, err
}

// TestEmptySlot: where nothing fills the slot, every name is a profile like any other: a file a person wrote, or an
// unknown name with the file to create.
func TestEmptySlot(t *testing.T) {
	m, contract := machineWith(t, map[string]string{"mine/one": "fs:\n  write: [/one]\n"})
	c, err := loadExtending(m, contract, "mine/one")
	if err != nil || strings.Join(c.FS.Write, ",") != "/one" {
		t.Fatalf("mine/one: %v, %v", c, err)
	}
	_, err = loadExtending(m, contract, "mine/other")
	var d agent.Diagnostic
	if !errors.As(err, &d) || !errors.Is(err, agent.ErrProfileNotFound) || !strings.Contains(d.Message, `profile "mine/other" not found`) ||
		!strings.Contains(d.Fix, filepath.Join("mine", "other.yaml")) {
		t.Errorf("mine/other: %v (fix %q)", err, d.Fix)
	}
}

// TestSlotIsAskedForItsNamesOnly: the source in the slot is asked for names under its prefix and for no other, before the
// profiles directory; what it does not have is read there, and its refusal is not passed over.
func TestSlotIsAskedForItsNamesOnly(t *testing.T) {
	m, contract := machineWith(t, map[string]string{
		"mine/both": "fs:\n  write: [/dir]\n", "mine/refused": "fs:\n  write: [/dir]\n", "mine/dir": "fs:\n  write: [/dir]\n",
		"mineral": "fs:\n  write: [/dir]\n", "team/mine": "fs:\n  write: [/dir]\n",
	})
	var names []string
	var uid int
	fill(t, func(got *config.Machine, u int) agent.ProfileSource {
		if got != m {
			t.Errorf("the slot was given another machine config")
		}
		uid = u
		return slotSource{&names, func(_ agent.Asker, name string) ([]byte, error) {
			switch name {
			case "mine/both":
				return []byte("fs:\n  write: [/slot]\n"), nil
			case "mine/refused":
				return nil, &agent.RefusedProfile{Why: "not yours", Fix: "ask"}
			}
			return nil, os.ErrNotExist
		}}
	})
	for name, want := range map[string]string{"mine/both": "/slot", "mine/dir": "/dir", "mineral": "/dir", "team/mine": "/dir", "tego/no-secrets": ""} {
		names = nil
		c, err := loadExtending(m, contract, name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if want != "" && strings.Join(c.FS.Write, ",") != want {
			t.Errorf("%s was served %v, want %s", name, c.FS.Write, want)
		}
		if asked := len(names) > 0; asked != strings.HasPrefix(name, mine) {
			t.Errorf("%s: the slot was asked for %v", name, names)
		}
	}
	if uid != os.Getuid() {
		t.Errorf("the slot was given the account %d", uid)
	}
	if _, err := loadExtending(m, contract, "mine/refused"); err == nil || !strings.Contains(err.Error(), "not yours") {
		t.Errorf("mine/refused: %v, want the slot's refusal and not the directory's file", err)
	}
	if _, err := loadExtending(nil, contract, "mine/both"); err == nil {
		t.Error("no machine config, and the slot was asked")
	}
}

// TestSlotTakesOneSource: a second source, or none, is a mistake of the build.
func TestSlotTakesOneSource(t *testing.T) {
	one := func(*config.Machine, int) agent.ProfileSource { return Dir{} }
	panics := func(prefix string, f Source) (p bool) {
		defer func() { p = recover() != nil }()
		SetSlot(prefix, f)
		return false
	}
	if !panics(mine, nil) || !panics("", one) {
		t.Error("a slot without a source or without a prefix was taken")
	}
	fill(t, one)
	if !panics(mine, one) {
		t.Error("a second source was taken")
	}
}
