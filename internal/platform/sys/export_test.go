// SPDX-License-Identifier: Apache-2.0

package sys

// leases is the count of leases out.
func (f *FD) leases() uint64 { return f.state.Load() & leaseMask }
