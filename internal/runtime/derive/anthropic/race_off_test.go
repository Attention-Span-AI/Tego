// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package anthropic

// raceEnabled is false without the race detector; see race_on_test.go.
const raceEnabled = false
