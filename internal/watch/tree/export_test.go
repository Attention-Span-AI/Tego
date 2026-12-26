// SPDX-License-Identifier: AGPL-3.0-only

package tree

// Has reports whether tgid is one of the session's live processes.
func (s *Session) Has(tgid int32) bool { _, ok := s.members[tgid]; return ok }
