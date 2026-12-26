// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/check/learn"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// learnExecAdmission is learn's compile of its own exec.allow proposal (ADR 0174 D15), as `tego run` compiles it, on the
// machine config this invocation loaded. The check itself (its contract, the table's answers) is
// learn.CompiledAdmission, which the dashboard's view uses too. A machine config that cannot be read, or a compile that
// fails, is an error, and learn then writes every program by its path.
func learnExecAdmission(ctx context.Context, mc *machineOnce) func(entries, execPath []string, cwd string) (learn.ExecAdmission, error) {
	return learn.CompiledAdmission(func(contract []byte, execPath []string, cwd string) (*agent.RuleTable, error) {
		m, err := mc.load()
		if err != nil {
			return nil, err
		}
		c, _, err := agent.LoadBytes("learn-check.yaml", contract, profileSources(m))
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(cwd) {
			cwd, _ = os.Getwd() // a record that names no working directory: this one
		}
		opts := append(learnCompileOptions(ctx, m), agent.Offline(), agent.DeferMissingPrograms(), agent.DeferMissingPaths(),
			agent.WithPATH(strings.Join(execPath, ":")), agent.WithCwd(cwd))
		rt, ds, err := agent.Compile(c, m, opts...)
		if err != nil {
			var msgs []string
			for _, d := range ds {
				if d.Severity == agent.SeverityError {
					msgs = append(msgs, d.Message)
				}
			}
			return nil, fmt.Errorf("%w: %s", err, strings.Join(msgs, "; "))
		}
		return rt, nil
	})
}
