// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"strings"
	"testing"
)

// lingerRig is a removal with --everything where the account's linger is on now, the list holds entry, and turning linger off
// is counted.
func lingerRig(t *testing.T, entry *createdThing, offErr error) (*uninstallRig, *int) {
	t.Helper()
	r := newRig(t)
	things := []createdThing{{Kind: createdFolder, Path: r.path(".local/bin")}}
	if entry != nil {
		things = append(things, *entry)
	}
	rigList(r, things...)
	calls := 0
	r.env.linger = func() (bool, string) { return true, "sudo loginctl disable-linger tego" }
	r.env.lingerOff = func(context.Context) error { calls++; return offErr }
	r.everythingYes()
	return r, &calls
}

// NixOS row, round fifteen: linger was on for the account before Tego was installed, and `tego uninstall --everything --yes`
// said "(it was off when Tego was installed)" and tried to turn it off, which would have stopped the person's own lingering
// services at logout. A removal leaves the machine as it was: it turns linger off only for a change Tego made itself.
func TestUninstallLeavesLingerAloneWhenItWasOnBeforeTego(t *testing.T) {
	r, calls := lingerRig(t, &createdThing{Kind: createdLingerAt, Linger: "on", User: "tego"}, nil)
	out := r.out.String()
	if *calls != 0 || strings.Contains(strings.ToLower(out), "linger") {
		t.Errorf("linger found on: turned off %d times, and the screen says:\n%s", *calls, out)
	}
	if len(r.list().of(createdLingerAt)) != 0 {
		t.Errorf("the list keeps an entry about linger that was the person's: %+v", r.list())
	}
}

// An entry Tego wrote because it turned linger on itself (By) is undone, and said so.
func TestUninstallTurnsOffLingerTegoTurnedOn(t *testing.T) {
	r, calls := lingerRig(t, &createdThing{Kind: createdLingerAt, Linger: "off", User: "tego", By: lingerBy}, nil)
	out := r.out.String()
	if *calls != 1 || !strings.Contains(out, "Turned linger back off for your account (Tego turned it on)") {
		t.Errorf("turned off %d times:\n%s", *calls, out)
	}
}

// An old list, written by a build that took the installer's reading for Tego's own act, holds "off" and no By: it cannot be
// known that Tego turned linger on (the guide only prints the line for the person to type), so it stays on and the screen
// says so once, with the command.
func TestUninstallOldListLeavesLingerOnAndSaysOnce(t *testing.T) {
	r, calls := lingerRig(t, &createdThing{Kind: createdLingerAt, Linger: "off", User: "tego"}, nil)
	out := r.out.String()
	if *calls != 0 {
		t.Errorf("linger turned off on the strength of an installer's reading")
	}
	if got := strings.Count(out, "Linger is on for your account, and Tego cannot tell whether it turned it on or you did"); got != 1 ||
		!strings.Contains(out, "sudo loginctl disable-linger tego") || strings.Contains(out, "it was off when Tego was installed") {
		t.Errorf("the sentence, %d times:\n%s", got, out)
	}
	if len(r.list().of(createdLingerAt)) != 0 {
		t.Errorf("the list keeps an entry that will never be used: %+v", r.list())
	}
}

// With no list at all nothing says who turned it on, and the screen says the same one sentence.
func TestUninstallWithNoRecordOfLingerSaysTheSameSentence(t *testing.T) {
	r, calls := lingerRig(t, nil, nil)
	if *calls != 0 || strings.Count(r.out.String(), "Tego cannot tell whether it turned it on or you did") != 1 {
		t.Errorf("turned off %d times:\n%s", *calls, r.out)
	}
}

// The turn-off a person's system refuses says "turn it off", never loginctl's own "Could not enable linger" (its wording of
// the failure of disable-linger, on a screen that says Tego tried to turn linger off).
func TestUninstallLingerRefusalNamesTheRightVerb(t *testing.T) {
	r, calls := lingerRig(t, &createdThing{Kind: createdLingerAt, Linger: "off", User: "tego", By: lingerBy},
		errString("exit status 1: Could not enable linger: Access denied"))
	out := r.out.String()
	if *calls != 1 || strings.Contains(out, "enable linger") || !strings.Contains(out, "(exit status 1: Could not turn linger off: Access denied)") ||
		!strings.Contains(out, "To turn it off: sudo loginctl disable-linger tego") || strings.Contains(out, "Turned linger back off") {
		t.Errorf("turned off %d times:\n%s", *calls, out)
	}
	if got := lingerOffWords("exit status 1: Could not enable linger: Access denied\nsecond line"); got != "exit status 1: Could not turn linger off: Access denied second line" {
		t.Errorf("lingerOffWords: %q", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
