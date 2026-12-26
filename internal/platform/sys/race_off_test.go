// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package sys

// raceEnabled is true in a -race build, where timing pins measure the detector's instrumentation.
const raceEnabled = false
