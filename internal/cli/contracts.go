// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/contractsrc"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func init() { register(cmdContracts) }

func cmdContracts() Command {
	var asJSON, verbose bool
	return Command{
		Name: "contracts", Summary: "find contracts and check today's files without running an agent",
		Usage: "[show <name|path>] [--json] [-v]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&asJSON, "json", false, "one versioned JSON object (spec/contracts/v1)")
			fs.BoolVar(&verbose, "v", false, "full hashes, context, compile warnings and the compiled table")
			fs.BoolVar(&verbose, "verbose", false, "same as -v")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			ctx, cancel := contractsContext(ctx)
			defer cancel()
			if fs.NArg() != 0 && (fs.NArg() != 2 || fs.Arg(0) != "show" || fs.Arg(1) == "") {
				message(stderr, "", 0, 0, "tego contracts: use tego contracts [show <name|path>] [--json] [-v]", codeUsage)
				return identity.ExitUsage
			}
			if err := ctx.Err(); err != nil {
				return contractsFailure(stdout, stderr, asJSON, "interrupted", "interrupted", err)
			}
			m, ds, err := loadMachine(config.TrustAbort)
			if err := ctx.Err(); err != nil {
				return contractsFailure(stdout, stderr, asJSON, "interrupted", "interrupted", err)
			}
			writeConfigDiagnostics(stderr, ds)
			if err != nil {
				return contractsConfigFailure(stdout, stderr, asJSON, err)
			}
			places, rerr := registryPlaces(m)
			if rerr != nil {
				return contractsConfigFailure(stdout, stderr, asJSON, rerr)
			}
			if err := ctx.Err(); err != nil {
				return contractsFailure(stdout, stderr, asJSON, "interrupted", "interrupted", err)
			}
			anchor, _ := anchorPath(m) // An unresolved anchor leaves the compiler's normal home guard.
			names := make([]string, 0)
			for _, kv := range launchEnviron() {
				name, _, _ := strings.Cut(kv, "=")
				names = append(names, name)
			}
			general := contractsrc.ReadGeneral(ctx, m, places.UID)
			opts := contracts.Options{General: &general, Machine: m, Places: places, PATH: os.Getenv("PATH"), Tiers: builtTiers(),
				CompileContext: contracts.CompileContext{ChainAnchor: anchor, OwnBinary: runningBinary(), RuntimeDirs: config.RuntimeDirBases(), EnvNames: names}}
			return runContracts(ctx, fs.Args(), opts, asJSON, verbose, stdout, stderr)
		},
	}
}

const contractsTimeout = 60 * time.Second

func contractsContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, contractsTimeout)
}

// contractsCaller marks the command's helper checks as a governed program's when this process sits inside a run, or
// looks it, or cannot tell (selfAnswer: only an outside answer is the person's): they never take the helper slots kept for a person's checks.
func contractsCaller(ctx context.Context) context.Context {
	return contracts.WithGovernedCaller(ctx, func() bool {
		return !selfAnswer().Outside()
	})
}

func runContracts(ctx context.Context, args []string, o contracts.Options, asJSON, verbose bool, stdout, stderr io.Writer) int {
	ctx, closeSession := contracts.WithHelperSession(contractsCaller(ctx))
	defer closeSession()
	// A check of a local disk that is slow to answer is waited for up to 30 seconds: say so once, on stderr, so the wait
	// is not silent (ADR 0144, "A local location is a busy disk, not a stuck mount").
	ctx = contracts.WithWaitNote(ctx, func(m string) { message(stderr, "", 0, 0, "note: tego contracts: "+m, codeDiskWait) })
	ctx, cancel := contractsContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return contractsFailure(stdout, stderr, asJSON, "interrupted", "interrupted", err)
	}
	selector := ""
	if len(args) == 2 {
		selector = args[1]
	}
	o.KeepTableFor = selector
	catalog, selector, code, done := catalogFor(ctx, selector, o, asJSON, stdout, stderr)
	if done {
		return code
	}
	if selector != "" {
		return showContract(catalog, selector, asJSON, verbose, stdout, stderr)
	}
	var err error
	if asJSON {
		err = writeJSON(stdout, catalog)
	} else {
		err = contracts.PrintList(stdout, catalog, verbose)
	}
	return contractsOutcome(stderr, err, catalog.ExitCode())
}

// catalogFor is the catalog the command works on: every contract the places hold, or, for a selector that is a path,
// the one it names (inspected at the path as the kernel walks it, which is then the selector). done says the command
// is over, with code.
func catalogFor(ctx context.Context, selector string, o contracts.Options, asJSON bool, stdout, stderr io.Writer) (catalog contracts.Catalog, walked string, code int, done bool) {
	if selector == "" || registry.IsName(selector) {
		return contracts.Discover(ctx, o), selector, identity.ExitOK, false
	}
	path := selector
	// Preserve a path's kernel walk before any filepath.Join/Clean changes it.
	if !filepath.IsAbs(selector) {
		path = o.Places.Dir + string(filepath.Separator) + selector
	}
	walked, placeErr := contracts.PlacePath(ctx, path)
	if err := ctx.Err(); err != nil {
		return catalog, "", contractsFailure(stdout, stderr, asJSON, "interrupted", "interrupted", err), true
	}
	if placeErr != nil {
		return catalog, "", contractsFailure(stdout, stderr, asJSON, "source-path", "cannot place that path", placeErr), true
	}
	return contracts.Inspect(ctx, walked, o), walked, identity.ExitOK, false
}

// showContract prints the one contract the selector names, with its check. A name cannot be proven unambiguous when
// discovery is incomplete, and one that is not found or is ambiguous is a finding.
func showContract(catalog contracts.Catalog, selector string, asJSON, verbose bool, stdout, stderr io.Writer) int {
	if registry.IsName(selector) && catalog.Incomplete {
		message(stderr, "", 0, 0, "tego contracts: discovery is incomplete, so that name cannot be proven unambiguous; give the contract's path", codeIO)
		return identity.ExitError
	}
	e, selErr := catalog.Select(selector)
	if selErr != nil {
		code := registry.CodeNotFound
		if errors.Is(selErr, contracts.ErrAmbiguous) {
			code = registry.CodeAmbiguous
		}
		message(stderr, "", 0, 0, "tego contracts: "+selErr.Error(), code)
		return identity.ExitFinding
	}
	show, err := catalog.Describe(*e)
	if err == nil {
		if asJSON {
			err = writeJSON(stdout, show)
		} else {
			err = contracts.PrintShow(stdout, show, verbose)
		}
	}
	// Other broken contracts do not fail a selected contract's check.
	selected := contracts.Catalog{Contracts: []contracts.Entry{*e}, Incomplete: catalog.Incomplete}
	if filepath.IsAbs(selector) {
		selected.Contracts[0].Ambiguous = false
	}
	return contractsOutcome(stderr, err, selected.ExitCode())
}

// contractsOutcome is code, unless the output could not be written.
func contractsOutcome(stderr io.Writer, err error, code int) int {
	if err != nil {
		message(stderr, "", 0, 0, "tego contracts: write output: "+err.Error(), codeIO)
		return identity.ExitError
	}
	return code
}

func contractsConfigFailure(stdout, stderr io.Writer, asJSON bool, err error) int {
	return contractsFailure(stdout, stderr, asJSON, "machine-context", "machine context", err)
}

func contractsFailure(stdout, stderr io.Writer, asJSON bool, code, what string, err error) int {
	message(stderr, "", 0, 0, "tego contracts: "+what+": "+err.Error(), codeIO)
	c := contracts.Catalog{Schema: contracts.Schema, Contracts: []contracts.Entry{}, Roots: []contracts.Root{},
		Issues: []contracts.Diagnostic{{Code: code, Message: err.Error(), Severity: agent.SeverityError}}, Incomplete: true, Context: contracts.ContextNote, Footer: contracts.Footer}
	if asJSON {
		_ = writeJSON(stdout, c)
	} else {
		_ = contracts.PrintList(stdout, c, false)
	}
	return identity.ExitError
}
