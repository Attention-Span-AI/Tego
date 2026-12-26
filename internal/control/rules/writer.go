// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
)

// Writer is the authority the rule service writes contracts through: a guarded read, a guarded replace with a base
// hash and a journal line, a revert from the journal, and the journal line of what "also apply now" did. Today it is
// localWriter, internal/rulefile in the bounded filesystem helper, the code `tego rule` writes through.
// The service process sends the complete guarded operation through its private pipe.
type Writer interface {
	// Read reads the contract at path through every guard and writes nothing.
	Read(path string) (*rulefile.File, error)
	// Replace writes text over the contract at path when it still holds base, and journals c.
	Replace(ctx context.Context, path, base string, text []byte, c rulefile.Change) (*rulefile.Entry, error)
	// Revert gives the contract of the journal's change id its old text back, while it holds that change's text.
	Revert(ctx context.Context, id string, o rulefile.RevertOptions) (*rulefile.Entry, error)
	// AppendLive journals the live blocks placed for the change of after it was written.
	AppendLive(ctx context.Context, of string, live []rulefile.Live) error
}

// Creator is the Writer that also writes a new contract where there is no file (rulefile.Create): never over a file,
// journaled as op create. A Writer that is not a Creator refuses "Set up a new agent" (new.go).
type Creator interface {
	Create(ctx context.Context, path string, text []byte, c rulefile.Change) (*rulefile.Entry, error)
}

// localWriter is Writer through internal/rulefile under one guard. Every write keeps the helper it runs in
// (contracts.KeepWorker): the helper ends with its caller, and an end between the contract and its journal line would
// leave a change that no page can show or undo.
type localWriter struct{ g rulefile.Guard }

func (w localWriter) Read(path string) (*rulefile.File, error) { return rulefile.Read(path, w.g) }

func (w localWriter) Replace(ctx context.Context, path, base string, text []byte, c rulefile.Change) (*rulefile.Entry, error) {
	done, err := contracts.KeepWorker(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	return rulefile.Replace(ctx, w.g, path, base, text, c)
}

func (w localWriter) Revert(ctx context.Context, id string, o rulefile.RevertOptions) (*rulefile.Entry, error) {
	done, err := contracts.KeepWorker(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	return rulefile.Revert(ctx, w.g, id, o)
}

func (w localWriter) AppendLive(ctx context.Context, of string, live []rulefile.Live) error {
	done, err := contracts.KeepWorker(ctx)
	if err != nil {
		return err
	}
	defer done()
	return rulefile.AppendLive(ctx, w.g.LedgerRoot, of, live)
}

func (w localWriter) Create(ctx context.Context, path string, text []byte, c rulefile.Change) (*rulefile.Entry, error) {
	done, err := contracts.KeepWorker(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	return rulefile.Create(ctx, w.g, path, text, c)
}

// writer is Service.Writer, else the local writer under the service's guard.
func (s *Service) writer() Writer {
	if s.Writer != nil {
		return s.Writer
	}
	return localWriter{s.guard()}
}

// boundCreator is boundWriter for a new contract written in the project folder held, the descriptor holdProject opened
// and checked: rulefile.Create pins it (Guard.Held) and never opens the folder by its path.
func (s *Service) boundCreator(id registry.DirectoryIdentity, held *sys.FD, before func() error) Writer {
	if s.Writer != nil {
		return s.Writer
	} // Injected writers are test or external authority seams.
	g := s.guard()
	g.ExpectedDirectory = &id
	g.Held = held
	g.BeforePublish = before
	return localWriter{g}
}

// boundWriter keeps the reviewed destination identity through the final descriptor open.
func (s *Service) boundWriter(id registry.DirectoryIdentity, before func() error) Writer {
	if s.Writer != nil {
		return s.Writer
	} // Injected writers are test or external authority seams.
	g := s.guard()
	g.ExpectedDirectory = &id
	g.BeforePublish = before
	return localWriter{g}
}
