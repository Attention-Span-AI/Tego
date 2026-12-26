// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

// acquire is acquireGen (whose doc is the contract) without the epoch.
func (s *slotTable) acquire(carriedOf func() (map[uint32]bool, error)) (uint32, error) {
	idx, _, err := s.acquireGen(carriedOf)
	return idx, err
}
