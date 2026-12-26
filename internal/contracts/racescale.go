// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package contracts

// raceScale multiplies this package's deadlines in a build with the race detector, and only there (racescale_off.go
// keeps them exactly in every other build). The compiler's own tests run 3.7 times slower under -race, and a builder
// preview, whose draft compile starts a race-instrumented child (about one second before it compiles anything), takes
// 3.3 to 9.0 s against 0.05 to 0.19 s. Ten puts the 3 s compilation budget at 30 s, more than three times the slowest
// request measured, and scales every deadline of the draft and helper compile path alike so their order is kept.
const raceScale = 10
