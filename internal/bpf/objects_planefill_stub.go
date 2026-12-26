// SPDX-License-Identifier: AGPL-3.0-only

//go:build !tegobpf

package bpf

// planeFillGenerated is empty in an untagged build, like generated (objects_stub.go).
var planeFillGenerated map[Object]binding
