// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// attrCalls is every syscall of the Chmod and Attr families of arch's table.
func attrCalls(t *testing.T, arch Arch) []sysNR {
	t.Helper()
	tab, err := tableFor(arch)
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]sysNR(nil), tab.Chmod...), tab.Attr...)
}

// TestDenyWriteSetNotifiesTheAttributeFamilies: no Landlock right covers a mode, owner or extended-attribute change,
// so a run whose table has a deny_write set has its filter notify the chmod, xattr and chown families at every
// record level, with no gate, for the supervisor to refuse one at or beneath a target. A table with no set, a
// hand-built one, notifies none of them outside record: full's chmod.
func TestDenyWriteSetNotifiesTheAttributeFamilies(t *testing.T) {
	target := []agent.FSRule{{Path: "/w/.git/hooks", Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Resolved: "/w/.git/hooks"}}
	for _, tc := range []struct {
		name string
		rt   *agent.RuleTable
		want uint32
	}{
		{"targets, summary", &agent.RuleTable{Contract: &agent.Contract{}, DenyWrite: target, Record: agent.RecordSummary}, retNotify},
		{"targets, off", &agent.RuleTable{Contract: &agent.Contract{}, DenyWrite: target, Record: agent.RecordOff}, retNotify},
		{"the built-in refusals alone", &agent.RuleTable{Contract: &agent.Contract{}, Builtins: &agent.BuiltinRefusals{}}, retNotify},
		{"no deny_write set", &agent.RuleTable{Contract: &agent.Contract{}, Record: agent.RecordSummary}, retAllow},
	} {
		h, _ := prepare(t, 7, tc.rt)
		if h.filterOpts.guardAttrs != tc.rt.ProtectsWrites() {
			t.Errorf("%s: Prepare's filter guards attributes %v, the table protects writes %v", tc.name, h.filterOpts.guardAttrs,
				tc.rt.ProtectsWrites())
		}
		for _, arch := range []Arch{ArchX86_64, ArchARM64} {
			for _, s := range attrCalls(t, arch) {
				if got := planeVerdict(t, arch, h.filterOpts, s.NR, 3, 0x1234, 0o777); got != tc.want {
					t.Errorf("%s: %s %s answered %#x, want %#x", tc.name, arch, s.Name, got, tc.want)
				}
			}
		}
	}
}

// TestPlaneFilterLeavesAttributeChangesToItsHooks: a plane whose attribute hooks are all attached refuses a change at
// or beneath a deny_write target on the inode, so its filter leaves the notifications a deny_write set added out
// again and names them dropped. One hook short it keeps every one of them (a kernel below 6.2 has no ACL hooks, and
// nothing here tells that from a hook that did not attach); record: full keeps its chmod notifications, and a write
// gate keeps both families.
func TestPlaneFilterLeavesAttributeChangesToItsHooks(t *testing.T) {
	for _, arch := range []Arch{ArchX86_64, ArchARM64} {
		tab, err := tableFor(arch)
		if err != nil {
			t.Fatal(err)
		}
		all := planeSkips(hookSet(planeAttrHooks...), false, false)
		if !all.attrs || !all.any() {
			t.Fatalf("every attribute hook attached: the skip %+v leaves the attribute families notified", all)
		}
		verdicts := func(o filterOpts, calls []sysNR) []uint32 {
			var out []uint32
			for _, s := range calls {
				out = append(out, planeVerdict(t, arch, o, s.NR, 3, 0x1234, 0o777))
			}
			return slices.Compact(out)
		}
		guard := filterOpts{abi: minTruncateABI, guardAttrs: true}
		if got := verdicts(guard, attrCalls(t, arch)); !slices.Equal(got, []uint32{retNotify}) {
			t.Errorf("%s with no plane: %#x, want every call notified", arch, got)
		}
		guard.plane = all
		if got := verdicts(guard, attrCalls(t, arch)); !slices.Equal(got, []uint32{retAllow}) {
			t.Errorf("%s under the plane's attribute hooks: %#x, want every call left to the kernel", arch, got)
		}
		for i := range planeAttrHooks {
			short := planeSkips(hookSet(slices.Delete(slices.Clone(planeAttrHooks), i, i+1)...), false, false)
			o := filterOpts{abi: minTruncateABI, guardAttrs: true, plane: short}
			if got := verdicts(o, attrCalls(t, arch)); short.attrs || !slices.Equal(got, []uint32{retNotify}) {
				t.Errorf("%s without %s: skip %v, verdicts %#x, want every call still notified", arch, planeAttrHooks[i], short.attrs, got)
			}
		}
		full := filterOpts{abi: minTruncateABI, guardAttrs: true, full: true, plane: planeSkips(hookSet(planeAttrHooks...), true, false)}
		if got := verdicts(full, tab.Chmod); !slices.Equal(got, []uint32{retNotify}) {
			t.Errorf("%s record: full under the plane: chmod %#x, want notified for the record", arch, got)
		}
		if got := verdicts(full, tab.Attr); !slices.Equal(got, []uint32{retAllow}) {
			t.Errorf("%s record: full under the plane: xattr and chown %#x, want left to the kernel", arch, got)
		}
		gated := filterOpts{abi: minTruncateABI, guardAttrs: true, gateWrite: true, plane: all}
		if got := verdicts(gated, attrCalls(t, arch)); !slices.Equal(got, []uint32{retNotify}) {
			t.Errorf("%s a write gate under the plane: %#x, want every call notified for its score", arch, got)
		}
	}
	base := filterOpts{abi: minTruncateABI, guardAttrs: true}
	raw, err := assembleFilter(NativeArch(), base)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handle{filter: raw, filterOpts: base}
	prog, dropped, err := h.PlaneFilter(hookSet(planeAttrHooks...))
	if err != nil || !slices.Equal(dropped, []string{"attributes"}) || slices.Equal(prog, raw) {
		t.Errorf("PlaneFilter with the attribute hooks: dropped %v, same filter %v, err %v", dropped, slices.Equal(prog, raw), err)
	}
	h.filterOpts.guardAttrs = false
	if _, dropped, _ := h.PlaneFilter(hookSet(planeAttrHooks...)); len(dropped) != 0 {
		t.Errorf("a filter that notified no attribute change: dropped %v, want none", dropped)
	}
}
