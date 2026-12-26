// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const (
	rigSlice = `app-tego\x2dagent.slice`
	rigCg    = `/user.slice/user-1000.slice/user@1000.service/app.slice/` + rigSlice
)

// sliceRig is the rig of an uninstall that finds the example unit's slice loaded, with its cgroup in a folder of the
// test's own. inside is what the slice's cgroup folder holds ("" for nothing).
func sliceRig(t *testing.T) *uninstallRig {
	t.Helper()
	r := newRig(t)
	r.units.present[rigSlice] = true
	r.units.cgroup = rigCg
	r.env.cgroupRoot = filepath.Join(t.TempDir(), "cgroup")
	if err := os.MkdirAll(filepath.Join(r.env.cgroupRoot, rigCg), 0o700); err != nil {
		t.Fatal(err)
	}
	r.env.yes, r.env.interactive = true, false
	return r
}

func (r *uninstallRig) stoppedSlice() bool { return r.units.called("stop " + rigSlice) }

// NixOS row, round twelve (A8): after the example agent unit was used and stopped, its slice stayed "loaded active
// active" in the user's manager after Tego was removed. Nothing is in it, so removing Tego stops it and says so.
func TestUninstallStopsTheEmptySliceOfTheExampleUnit(t *testing.T) {
	r := sliceRig(t)
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if !r.stoppedSlice() || r.units.present[rigSlice] {
		t.Errorf("the empty slice was not stopped: %v", r.units.calls)
	}
	if out := r.out.String(); !strings.Contains(out, "Stopped the empty slice "+rigSlice) {
		t.Errorf("what was removed does not list the slice:\n%s", out)
	}
}

// The slice goes after the services in it: with --stop-agents the instance is stopped first and the slice is then empty;
// without it the instance still runs, the slice is left alone and the last screen says why.
func TestUninstallStopsASliceOnlyAfterItsServicesAreGone(t *testing.T) {
	const inst = "tego-agent@retriever.service"
	t.Run("the person stops the services", func(t *testing.T) {
		r := sliceRig(t)
		r.units.present[inst] = true
		r.units.members = map[string][]string{rigSlice: {inst}}
		r.env.stopAgents = true
		if code := r.run(""); code != identity.ExitOK {
			t.Fatalf("exit %d\n%s", code, r.out)
		}
		if !r.stoppedSlice() || r.units.present[rigSlice] || r.units.present[inst] {
			t.Errorf("slice present %v, instance present %v: %v", r.units.present[rigSlice], r.units.present[inst], r.units.calls)
		}
		if a, b := indexOf(r.units.calls, "stop "+inst), indexOf(r.units.calls, "stop "+rigSlice); a < 0 || b < a {
			t.Errorf("the slice was stopped before the service in it: %v", r.units.calls)
		}
	})
	t.Run("the services stay", func(t *testing.T) {
		r := sliceRig(t)
		r.units.present[inst] = true
		r.units.members = map[string][]string{rigSlice: {inst}}
		if code := r.run(""); code != identity.ExitOK {
			t.Fatalf("exit %d\n%s", code, r.out)
		}
		if r.stoppedSlice() || !r.units.present[rigSlice] || !r.units.present[inst] {
			t.Fatalf("a slice with a service in it was stopped: %v", r.units.calls)
		}
		out := r.out.String()
		for _, want := range []string{rigSlice + ": left loaded, it holds " + inst, "Stopped the empty slice"} {
			if want == "Stopped the empty slice" {
				if strings.Contains(out, want) {
					t.Errorf("output says the slice was stopped:\n%s", out)
				}
				continue
			}
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
	})
}

// A process (or a unit's process group) in the slice's cgroup, or a cgroup Tego cannot look at, keeps the slice: stopping
// a slice stops everything in it, so it is stopped only on the word of both the manager and the cgroup.
func TestUninstallLeavesASliceItCannotProveEmpty(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(*uninstallRig)
		want    string
	}{
		"a process": {func(r *uninstallRig) {
			write(r.t, filepath.Join(r.env.cgroupRoot, rigCg, "cgroup.procs"), "4242\n")
		}, "a process still runs in it"},
		"a unit's cgroup": {func(r *uninstallRig) {
			if err := os.Mkdir(filepath.Join(r.env.cgroupRoot, rigCg, "tego-agent@x.service"), 0o700); err != nil {
				r.t.Fatal(err)
			}
		}, "it holds a unit's process group (tego-agent@x.service)"},
		"no cgroup mount known": {func(r *uninstallRig) { r.env.cgroupRoot = "" }, "Tego could not look at its processes"},
		"an odd cgroup path":    {func(r *uninstallRig) { r.units.cgroup = "/../../etc" }, "Tego could not look at its processes"},
	} {
		t.Run(name, func(t *testing.T) {
			r := sliceRig(t)
			tc.prepare(r)
			if code := r.run(""); code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, r.out)
			}
			if r.stoppedSlice() || !r.units.present[rigSlice] {
				t.Fatalf("the slice was stopped: %v", r.units.calls)
			}
			if out := r.out.String(); !strings.Contains(out, rigSlice+": left loaded, "+tc.want) {
				t.Errorf("output lacks the reason %q:\n%s", tc.want, out)
			}
		})
	}
}

// Only the two slices the example templates make are ever looked at, and nothing is asked or stopped when there is none.
func TestUninstallTouchesNoOtherSlice(t *testing.T) {
	r := sliceRig(t)
	delete(r.units.present, rigSlice)
	r.units.present[`app-tego\x2dsomething.slice`] = true
	r.units.present["app-tego-mine.slice"] = true
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	for _, c := range r.units.calls {
		if strings.HasPrefix(c, "stop app-") || strings.HasPrefix(c, "list-dependencies") {
			t.Errorf("a slice of the person's was looked at or stopped: %q", c)
		}
	}
}

func indexOf(calls []string, want string) int {
	for i, c := range calls {
		if c == want {
			return i
		}
	}
	return -1
}
