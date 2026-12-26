// SPDX-License-Identifier: AGPL-3.0-only

package pathcheck

import (
	"errors"

	"github.com/attention-span-ai/tego/internal/contracts"
)

// ErrNoAnswer is a write that a helper was asked for and that was not answered in time: it may have been made, since a
// file is renamed into place before the helper answers and a busy disk can hold the helper there. The caller must not
// say that nothing was changed; what was to be written says what is there.
var ErrNoAnswer = errors.New("no answer came in time")

// noAnswer is the exchange's error in its own words, as ErrNoAnswer.
type noAnswer struct{ error }

func (e noAnswer) Unwrap() []error { return []error{ErrNoAnswer, e.error} }

// NoAnswer is the error of an exchange that asked for a write, as ErrNoAnswer. It is err itself when no helper started
// or none was asked: then nothing is changed.
func NoAnswer(err error) error {
	if err == nil || IsBusy(err) || contracts.IsNotAsked(err) || contracts.IsHelpersStuck(err) || contracts.IsSlotsHeld(err) {
		return err
	}
	return noAnswer{err}
}
