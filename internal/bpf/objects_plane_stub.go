// SPDX-License-Identifier: AGPL-3.0-only

//go:build !tegobpf

package bpf

// planeGenerated is empty in an untagged build, like generated (objects_stub.go).
var planeGenerated map[Object]binding
