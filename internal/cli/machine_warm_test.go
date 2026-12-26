// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// warmAs describes a machine to tego machine warm: who it runs as, and what doctor.Warm answers; calls counts them.
func warmAs(t *testing.T, root bool, res doctor.WarmResult, err error) *int {
	t.Helper()
	prevPriv, prevRun := warmPrivileged, warmRun
	t.Cleanup(func() { warmPrivileged, warmRun = prevPriv, prevRun })
	calls := new(int)
	warmPrivileged = func() bool { return root }
	warmRun = func(context.Context, *config.Machine) (doctor.WarmResult, error) {
		*calls++
		return res, err
	}
	return calls
}

// TestMachineWarmRefusesWithoutRoot: a caller that is not root of the initial user namespace gets the words and the
// sudo line, exit 125 [privilege], and nothing is probed (the answer is root's and the check loads kernel programs).
func TestMachineWarmRefusesWithoutRoot(t *testing.T) {
	calls := warmAs(t, false, doctor.WarmResult{}, nil)
	code, out, errs := run(t, "machine", "warm")
	if code != identity.ExitLauncher || out != "" || *calls != 0 {
		t.Fatalf("exit %d, stdout %q, probes %d", code, out, *calls)
	}
	for _, want := range []string{"needs root", "[privilege]", "machine warm"} {
		if !strings.Contains(errs, want) {
			t.Errorf("stderr %q lacks %q", errs, want)
		}
	}
}

// TestMachineWarmTakesNoArguments: a stray word is a usage error, whoever asks.
func TestMachineWarmTakesNoArguments(t *testing.T) {
	calls := warmAs(t, true, doctor.WarmResult{Outcome: doctor.WarmDone}, nil)
	if code, _, errs := run(t, "machine", "warm", "now"); code != identity.ExitUsage || !strings.Contains(errs, "takes no arguments") || *calls != 0 {
		t.Errorf("exit %d, stderr %q, probes %d", code, errs, *calls)
	}
}

// TestMachineWarmSaysWhatItDid: each outcome has its line and its exit status; a boot unit that kept nothing on a
// machine that could have kept something fails (125), so systemd shows it, while a machine with no root tier does not.
func TestMachineWarmSaysWhatItDid(t *testing.T) {
	for name, tc := range map[string]struct {
		res      doctor.WarmResult
		err      error
		wantCode int
		wantOut  string
		wantErr  string
	}{
		"warmed": {res: doctor.WarmResult{Outcome: doctor.WarmDone, Took: 11250 * time.Millisecond}, wantOut: "kept for this boot (took 11.3s)"},
		"already": {res: doctor.WarmResult{Outcome: doctor.WarmAlready, Answer: doctor.MachineAnswer{AgeSeconds: 134}},
			wantOut: "already kept 2m14s ago; nothing to do"},
		"no root tier": {res: doctor.WarmResult{Outcome: doctor.WarmNothing}, wantOut: "runs no root tier"},
		"not shared": {res: doctor.WarmResult{Outcome: doctor.WarmNotShared, Answer: doctor.MachineAnswer{Why: "this process does not hold every capability"}},
			wantCode: identity.ExitError, wantErr: "does not hold every capability"},
		"not kept":  {res: doctor.WarmResult{Outcome: doctor.WarmNotKept}, wantCode: identity.ExitError, wantErr: "[machine-warm]"},
		"cut short": {err: errors.New("doctor: context canceled"), wantCode: identity.ExitError, wantErr: "doctor: context canceled"},
	} {
		warmAs(t, true, tc.res, tc.err)
		code, out, errs := run(t, "machine", "warm")
		if code != tc.wantCode || !strings.Contains(out, tc.wantOut) || !strings.Contains(errs, tc.wantErr) {
			t.Errorf("%s: exit %d (want %d), stdout %q (want %q), stderr %q (want %q)", name, code, tc.wantCode, out, tc.wantOut, errs, tc.wantErr)
		}
		if tc.wantOut == "" && out != "" || tc.wantErr == "" && errs != "" {
			t.Errorf("%s: unexpected output: stdout %q stderr %q", name, out, errs)
		}
	}
}
