// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// cmdRulesImport is `tego rules import <file | https link>`: it brings rules into the user registry, the one place
// tego setup offers them from ("Use saved rules") and tego run <name> finds them. They are checked for what needs no
// project (their form, names, commands, hosts); a program they name that isn't installed yet is a warning, and their
// folders are checked in the project tego setup links them to. Rules of the same name are replaced only when the
// person says so, or with --force.
func cmdRulesImport() Command {
	var force bool
	return Command{
		Name:    "rules import",
		Summary: "bring a rules file or an https link into your saved rules",
		Usage:   "<file | https link> [--force]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&force, "force", false, "replace saved rules of the same name without asking")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 1 {
				message(stderr, "", 0, 0, "tego rules import: give one rules file or https link: tego rules import <file | https link>", codeUsage)
				return identity.ExitUsage
			}
			src := fs.Arg(0)
			m := verbMachine("rules import", stderr)
			if m == nil {
				return identity.ExitError
			}
			text, err := importSource(ctx, src)
			if err != nil {
				message(stderr, "", 0, 0, "tego rules import: "+err.Error(), codeIO)
				return identity.ExitFinding
			}
			name, text, err := importName(src, text)
			if err != nil {
				message(stderr, "", 0, 0, "tego rules import: "+err.Error(), agent.CodeSchema)
				return identity.ExitFinding
			}
			// Checked in an empty folder: no project is known yet, so nothing passes because of what happens to be in
			// the folder the command runs in. tego setup checks the folders in the agent's own project.
			neutral, err := os.MkdirTemp("", "tego-import-")
			if err != nil {
				message(stderr, "", 0, 0, "tego rules import: "+err.Error(), codeIO)
				return identity.ExitError
			}
			defer func() { _ = os.RemoveAll(neutral) }()
			_, err = checkRules(ctx, m, src, text, stderr, agent.WithCwd(neutral), agent.DeferMissingPaths())
			if err != nil {
				fmt.Fprintln(stdout, "✗ Not imported: the rules have errors (above); fix them and import again")
				return identity.ExitFinding
			}
			places, rerr := registryPlaces(m)
			if rerr != nil {
				printRefusedName(stderr, "tego rules import", rerr)
				return identity.ExitError
			}
			sv := registry.Save{Places: places, Name: name, Text: text, From: []string{places.Dir}}
			dest, err := sv.Path()
			if err != nil {
				message(stderr, "", 0, 0, "tego rules import: "+err.Error(), agent.CodeSchema)
				return identity.ExitFinding
			}
			replace := false
			if _, err := os.Stat(dest); err == nil {
				terminal := isTerminalFile(os.Stdin)
				yes, err := askOverwrite(os.Stdin, terminal, stdout, tildeHome(dest, m.Home)+" already exists", force)
				if err != nil {
					return identity.ExitError
				}
				if !yes {
					if !terminal {
						message(stderr, dest, 0, 0, "tego rules import: "+tildeHome(dest, m.Home)+" already exists; give --force to replace it", registry.CodeEntry)
						return identity.ExitFinding
					}
					fmt.Fprintf(stdout, "✓ Kept %s as it is\n", tildeHome(dest, m.Home))
					return identity.ExitOK
				}
				replace = true
				sv.From = nil // the name resolves to the very rules being replaced
			}
			if _, err := saveGuideRules(sv, replace); err != nil {
				var se *registry.SaveError
				if errors.As(err, &se) {
					message(stderr, dest, 0, 0, "tego rules import: "+err.Error(), registry.CodeEntry)
					return identity.ExitFinding
				}
				message(stderr, dest, 0, 0, "tego rules import: "+err.Error()+": nothing was written", codeIO)
				return identity.ExitError
			}
			where := ""
			if setupHost() == hostMac {
				where = "Tego's VM: "
			}
			fmt.Fprintf(stdout, "✓ Imported %s into %s%s\n", name, where, tildeHome(dest, m.Home))
			writeHint(stderr, "use these rules for your agent (Use saved rules)", "tego setup")
			return identity.ExitOK
		},
	}
}

// importSource is the rules text src names: a file, or an https link fetched with importFetch. A plain http link is
// refused before anything is fetched.
func importSource(ctx context.Context, src string) ([]byte, error) {
	switch {
	case strings.HasPrefix(src, "http://"):
		return nil, errors.New("use an https link; http links are refused")
	case strings.HasPrefix(src, "https://"):
		b, err := importFetch(ctx, src)
		if err != nil {
			return nil, fmt.Errorf("could not download %s: %w", src, err)
		}
		return b, nil
	}
	b, err := readRulesPath(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s doesn't exist", src)
	}
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", src, err)
	}
	return b, nil
}

// importFetch downloads an https link with curl, as tego update fetches its installer: https only, through every
// redirect too, at most 5 of them, 30 seconds, and no more than a contract may hold. Tests replace it.
var importFetch = func(ctx context.Context, url string) ([]byte, error) {
	curl, err := lookAbsolute("curl", os.Environ())
	if err != nil {
		return nil, err
	}
	got := &capWriter{max: agent.MaxContractSize, tooLong: "it is larger than rules may be"}
	c := proc.Command(curl, "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
		"--max-time", "30", "--max-filesize", fmt.Sprint(agent.MaxContractSize), "--", url)
	c.Stdout = got
	c.Stderr = io.Discard
	if _, err := proc.Start(c); err != nil {
		return nil, err
	}
	if err := c.Wait(); err != nil {
		if got.err != nil {
			return nil, got.err
		}
		if c.ProcessState != nil {
			return nil, errors.New(curlWhy(c.ProcessState.ExitCode()))
		}
		return nil, err
	}
	if got.buf.Len() == 0 {
		return nil, errors.New("nothing came back")
	}
	return got.buf.Bytes(), nil
}

// importName is the saved rules' name: their own name: line, or else the file or link's base name without .yaml or
// .yml, then written into the rules as their name:.
func importName(src string, text []byte) (string, []byte, error) {
	if l := rulesNameLine.Find(text); l != nil {
		v, _, _ := strings.Cut(strings.TrimPrefix(string(l), "name:"), " #") // a YAML comment after the value
		n := strings.Trim(strings.TrimSpace(v), `"'`)
		if !registry.IsName(n) {
			return "", nil, fmt.Errorf("%s names its rules %q; a name is lowercase letters, digits and -, at most 40", src, n)
		}
		return n, text, nil
	}
	base := path.Base(src)
	if !strings.HasPrefix(src, "https://") {
		base = filepath.Base(src)
	}
	n := strings.TrimSuffix(strings.TrimSuffix(base, ".yaml"), ".yml")
	if !registry.IsName(n) {
		return "", nil, fmt.Errorf("%s has no name: line; add one, for example name: my-agent", src)
	}
	line := []byte("name: " + n + "\n")
	if rest, ok := bytes.CutPrefix(text, []byte("---\n")); ok { // keep the document marker first: one document
		return n, append(append([]byte("---\n"), line...), rest...), nil
	}
	return n, append(line, text...), nil
}

// curlWhy says in words why curl did not fetch a link, from its exit status (curl(1), EXIT CODES).
func curlWhy(status int) string {
	switch status {
	case 6:
		return "its host name does not resolve; check the link and your network"
	case 7:
		return "its server cannot be reached; check your network"
	case 22:
		return "the server answered that it has no such file (or gives no access to it); check the link"
	case 28:
		return "it took longer than 30 seconds"
	case 35, 60:
		return "its https certificate could not be checked"
	case 47:
		return "it redirects more than 5 times"
	case 1:
		return "it is not an https link, or it redirects to one that is not"
	}
	return fmt.Sprintf("curl stopped with status %d", status)
}
