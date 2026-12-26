// SPDX-License-Identifier: AGPL-3.0-only

package sys

// leases is the count of leases out.
func (f *FD) leases() uint64 { return f.state.Load() & leaseMask }
