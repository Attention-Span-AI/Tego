// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// codeWarm is the diagnostic code of a warm that kept nothing.
const codeWarm = "machine-warm"

// warmPrivileged says whether the caller may keep the machine answer: root of the initial user namespace. A variable
// so a test can be root.
var warmPrivileged = config.InitNSRoot

// warmRun is doctor.Warm; a test replaces it.
var warmRun = doctor.Warm

// cmdMachineWarm is `tego machine warm`: the kernel check a first root-tier run of a boot makes, done ahead as root,
// so that run starts without it. It keeps the answer a root `tego doctor` keeps and reads nothing it did not just
// probe; a run uses the answer only while its own key still equals the answer's (doctor.Warm). The boot unit
// examples/systemd/tego-warm.service and the NixOS option programs.tego.warmAtBoot run it.
func cmdMachineWarm() Command {
	return Command{
		Name:    "machine warm",
		Summary: "(root) do the first root run's kernel check ahead, once per boot",
		Usage:   "",
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego machine warm: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if !warmPrivileged() {
				command, why := sudoSelf("machine warm")
				next := "run it as " + command
				if why != "" {
					next = why
				}
				message(stderr, "", 0, 0, "tego machine warm: needs root of the initial user namespace (the answer it keeps is "+
					"root's, in /run/tego, and the check loads kernel programs): "+next, codePrivilege)
				return identity.ExitLauncher
			}
			m := verbMachine("machine warm", stderr)
			if m == nil {
				return identity.ExitError
			}
			return writeWarm(ctx, m, stdout, stderr)
		},
	}
}

func writeWarm(ctx context.Context, m *config.Machine, stdout, stderr io.Writer) int {
	res, err := warmRun(ctx, m)
	if err != nil {
		message(stderr, "", 0, 0, "tego machine warm: "+err.Error(), codeIO)
		return identity.ExitError
	}
	switch res.Outcome {
	case doctor.WarmAlready:
		fmt.Fprintf(stdout, "machine warm: already kept %s ago; nothing to do\n", time.Duration(res.Answer.AgeSeconds)*time.Second)
	case doctor.WarmDone:
		fmt.Fprintf(stdout, "machine warm: the kernel check is kept for this boot (took %s); a root tego run of this binary skips it\n",
			res.Took.Round(100*time.Millisecond))
	case doctor.WarmNotShared:
		message(stderr, "", 0, 0, "tego machine warm: this process cannot keep an answer that a root run would read ("+res.Answer.Why+
			"); nothing was probed; run it as root with every capability, in the initial namespaces, as the boot unit does", codeWarm)
		return identity.ExitError
	case doctor.WarmNothing:
		fmt.Fprintln(stdout, "machine warm: this machine runs no root tier, so there is no kernel check to keep; tego doctor says why")
	case doctor.WarmNotKept:
		message(stderr, "", 0, 0, "tego machine warm: the kernel check ran, but no answer was kept (a program did not load, or a "+
			"kernel setting changed while it ran); the first root run probes as before; tego machine check --verbose as root shows the rows", codeWarm)
		return identity.ExitError
	}
	return identity.ExitOK
}
