// SPDX-License-Identifier: AGPL-3.0-only

package rows

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// TestKubectlReadsTheReferencesGlobalOptions: a global option the row does not list, written before the subcommand,
// refuses the start under an entry such as "kubectl get" (an unknown option could take the next word, so the command
// behind it is not known). The row lists every option kubectl's reference gives the root command, each with the
// arity the reference gives it: a value option takes the next word, so that word is never the command; a flag, and
// an option whose value must be attached (--version), does not.
//
// --version is written as an option whose value must be attached (the reference's version[=true]). For a long option
// with no short letter, at levels whose syntax has no BoolValues, that reads exactly as a flag does: neither takes the
// next word, and both take a value written after "=". The two differ only for a short letter (an attached -vX) and
// where BoolValues lets a flag take a following true or false. So no command line tells them apart for allow or
// refuse, and the lines below hold the reading both share; the last check fails if either fact stops holding, when a
// line that tells them apart becomes possible and is owed here.
func TestKubectlReadsTheReferencesGlobalOptions(t *testing.T) {
	ix := rules(t, "allow: kubectl get")
	const allowed, unlisted = "allowed exec.allow[kubectl get]", "refused exec.args[kubectl]"
	for _, c := range []struct{ line, want string }{
		{"kubectl --disable-compression get pods", allowed},
		{"kubectl --disable-compression delete pod x", unlisted},
		{"kubectl --as-user-extra scopes=view get pods", allowed},
		{"kubectl --as-user-extra=scopes=view get pods", allowed},
		{"kubectl --as-user-extra get delete pod x", unlisted},
		{"kubectl --proxy-url http://127.0.0.1:3128 get pods", allowed},
		{"kubectl --proxy-url get delete pod x", unlisted},
		{"kubectl --storage-driver-buffer-duration 1m get pods", allowed},
		{"kubectl --storage-driver-db cadvisor get pods", allowed},
		{"kubectl --storage-driver-db get delete pod x", unlisted},
		{"kubectl --storage-driver-host localhost:8086 get pods", allowed},
		{"kubectl --storage-driver-password root get pods", allowed},
		{"kubectl --storage-driver-secure get pods", allowed},
		{"kubectl --storage-driver-secure delete pod x", unlisted},
		{"kubectl --storage-driver-table stats get pods", allowed},
		{"kubectl --storage-driver-user root get pods", allowed},
		{"kubectl --version get pods", allowed},
		{"kubectl --version=raw get pods", allowed},
		{"kubectl --version delete pod x", unlisted},
		// An option no reference lists stays unknown, and the start behind it refused.
		{"kubectl --no-such-global get pods", unlisted},
	} {
		if got := decided(run(ix, words(c.line)...)); got != c.want {
			t.Errorf("%s: %s, want %s", c.line, got, c.want)
		}
	}
	// oc shares the row.
	if got := decided(run(rules(t, "allow: oc get"), words("oc --disable-compression get pods")...)); got != "allowed exec.allow[oc get]" {
		t.Errorf("oc --disable-compression get pods: %s", got)
	}
	// The facts the doc comment's "reads exactly as a flag does" rests on.
	row := kubectl("kubectl")
	for _, o := range row.Root.Opts {
		if o.Name == "version" && (o.Arg != execmatch.ArgOptional || o.Short != "") {
			t.Errorf("--version is %+v: a short letter or another arity makes a line that tells it from a flag; add it above", o)
		}
	}
	levels := []*execmatch.Level{row.Root}
	for len(levels) > 0 {
		lv := levels[0]
		levels = levels[1:]
		if lv.Syntax.BoolValues {
			t.Errorf("a kubectl level reads BoolValues: a flag there takes a following true or false and --version does not; add that line above")
		}
		for _, sub := range lv.Subs {
			levels = append(levels, sub)
		}
	}
}
