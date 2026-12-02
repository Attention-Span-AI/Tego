// SPDX-License-Identifier: Apache-2.0

//go:build !race

package testutil

// raceBuild is true when the test binary is built with the race detector.
const raceBuild = false
