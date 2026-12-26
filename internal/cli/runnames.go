// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/check/devnames"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// nameNoticeBudget bounds the time a run's start spends reading earlier runs to compare its names with them.
const nameNoticeBudget = 5 * time.Second

// writeNameNotice prints, before the agent starts, the block of ADR 0174 D20 when a program name now leads to another file
// than it did in the last run of this contract in this folder, or is now supplied by a dev shell, or is now found in a
// folder of the person's own, where the last run found it elsewhere. It asks nothing and refuses nothing, and prints nothing
// on a first run or when nothing moved. It reads the ledger on a machine with a /nix/store, or when a name lies in a
// /nix/store folder on the run's PATH, and only for a contract that has a bare name: the last run may have found a name in a
// store folder that this run finds nowhere near one. A ledger it cannot read says nothing.
func writeNameNotice(ctx context.Context, stderr io.Writer, cmd string, m *config.Machine, rt *agent.RuleTable, src *record.ContractSource) {
	if src == nil || len(rt.BareBindings()) == 0 || !agent.NixStorePresent() && len(rt.StoreBindings()) == 0 {
		return
	}
	root, err := ledgerRootOf(m)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, nameNoticeBudget)
	defer cancel()
	text := nameNotice(ctx, ledger.NewRunRepository(root), rt, src.Path, runCwd(), cmd)
	// Each line on its own: Printable writes a newline as an escape, and the file names in the block come from the record.
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if line != "" {
			fmt.Fprintln(stderr, record.Printable(line))
		}
	}
}

// folderGone says that the folder the person is in does not exist any more, "" where it does. A build or a git command that
// deletes a folder and makes it again leaves the terminal in the deleted one, where $PWD names the new one.
func folderGone() string {
	if _, err := os.Getwd(); !errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	return "the folder this terminal is in does not exist any more; if it was deleted and made again, type cd \"$PWD\" and try " +
		"again, otherwise go to your project's folder"
}

// runCwd is the working folder a run records: getcwd(2)'s answer with every link followed.
func runCwd() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(cwd); err == nil {
		return real
	}
	return cwd
}

// nameFileExists and nameFileKind read the files a notice speaks of; variables so a test can name files that are not in /nix/store.
var (
	nameFileExists = devnames.Exists
	nameFileKind   = devnames.Kind
	// nameFileClass is the class of the place a bare name's file was found in, for the user who started the run.
	nameFileClass = agent.InvokerFileClass
)

// nameNotice is the block for rt's names against the last run of contract in cwd found in repo, "" when there is nothing to
// say. A last run that bound no name in a store folder is compared too: its exec_bound_elsewhere says where it found the rest.
func nameNotice(ctx context.Context, repo devnames.Repository, rt *agent.RuleTable, contract, cwd, cmd string) string {
	if cwd == "" {
		return ""
	}
	prev, err := devnames.FindPrevious(ctx, repo, contract, cwd)
	if err != nil || prev == nil {
		return ""
	}
	changes := devnames.Changes(*prev, rt.StoreBindings(), rt.ElsewhereBindings(nameFileClass), nameFileExists, nameFileKind)
	if len(changes) == 0 {
		return ""
	}
	writers, cut := devnames.Writers(ctx, repo, prev.RunID, cwd)
	return devnames.Notice{Contract: contract, Previous: *prev, Changes: changes, Writers: writers, WritersCut: cut}.Text(cmd)
}
