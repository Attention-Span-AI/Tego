// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package rulesview

// raceEnabled: the race detector slows everything several times over, so timing tests skip.
const raceEnabled = true
