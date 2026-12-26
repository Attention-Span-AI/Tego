// SPDX-License-Identifier: AGPL-3.0-only

// Package fifo is a map with a bound: Map holds at most a fixed number of keys, and a new key put into a full Map
// drops the key put first. The supervisor's per-thread caches, the forwarder's cgroup directories and the
// dashboard's per-run memos use it. It does no locking: each caller holds its own mutex, often across more than one
// call.
//
// Imports: the standard library only.
// Must not import: anything under internal/ or pkg/ (a leaf).
package fifo
