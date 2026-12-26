// SPDX-License-Identifier: AGPL-3.0-only

//go:build !tegotesthooks

package contracts

// testHooksBuild says this test binary is built with -tags tegotesthooks (keptslots_testhook.go is in it).
const testHooksBuild = false
