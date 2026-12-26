// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// An agent that runs on Node.js, on a machine that has none: the guide fetches Node.js from nodejs.org, checks it
// against nodePin, unpacks it in a folder of Tego's own (nodeDirRel) and installs the agent there with npm. Nothing
// needs root, no Node.js of the person's is replaced, and `tego uninstall` offers to take the folder away again
// (uninstall_node.go).

// nodeRelease is one Node.js release: its version and, for each architecture as nodejs.org names it, the SHA-256 of
// its linux .tar.gz.
type nodeRelease struct {
	version string
	sums    map[string]string
}

// nodePin is the release the guide fetches, the one place that names it.
//
// To renew it: take the newest release of the 22 or 24 line whose "lts" is a name in https://nodejs.org/dist/index.json,
// copy its two sums from https://nodejs.org/dist/<version>/SHASUMS256.txt (the linux-x64 and linux-arm64 .tar.gz lines),
// and run `tego setup` for Pi on a machine with no Node.js.
var nodePin = nodeRelease{
	version: "v22.24.0",
	sums: map[string]string{
		"x64":   "041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463",
		"arm64": "c43161714546e5d65752727747aa2cec49248b03429bc26d406a8c1b097cee85",
	},
}

const (
	// nodeDirRel is the folder the guide unpacks Node.js into, under the home. Not in ~/.tego: no run may read that.
	nodeDirRel = ".local/share/tego/nodejs"
	localBin   = ".local/bin"
)

// nodeArch is this processor's name in nodejs.org's file names, "" for one nodePin has no file for.
func nodeArch() string {
	return map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
}

func (r nodeRelease) url(arch string) string {
	return "https://nodejs.org/dist/" + r.version + "/node-" + r.version + "-linux-" + arch + ".tar.gz"
}

var nodeVersionLine = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.[0-9]+`)

// nodeAtLeast reports whether version (v22.24.0, or without the v) is min (22.19) or newer.
func nodeAtLeast(version, min string) bool {
	have := nodeVersionLine.FindStringSubmatch(version)
	wantMajor, wantMinor, ok := strings.Cut(min, ".")
	if have == nil || !ok {
		return false
	}
	num := func(s string) int { n, _ := strconv.Atoi(s); return n }
	major, minor := num(have[1]), num(have[2])
	return major > num(wantMajor) || (major == num(wantMajor) && minor >= num(wantMinor))
}

// nodeLinks are the names the guide links from ~/.local/bin into Tego's Node.js: Node's own programs and the agent's.
func nodeLinks(program string) []string { return []string{"node", "npm", "npx", program} }

// linksInto reports whether path is a symbolic link to something in dir.
func linksInto(path, dir string) bool {
	to, err := os.Readlink(path)
	return err == nil && strings.HasPrefix(to, dir+"/")
}

// nodeFor makes sure the Node.js that a needs is there before its installer runs. handled says the step is over with
// code: the agent was installed together with Tego's own Node.js, or it cannot be and the lines above say what to do.
// Not handled: this machine's Node.js will do, and the agent's own installer is next.
func (g *walk) nodeFor(ctx context.Context, a guideAgent, name, home string) (code int, handled bool, err error) {
	if a.node == "" {
		return identity.ExitOK, false, nil
	}
	dir := filepath.Join(home, nodeDirRel)
	for _, program := range []string{"node", "npm"} {
		if why := programOfProject(program, home); why != "" {
			g.bad(why)
			return identity.ExitFinding, true, nil
		}
	}
	if at, err := guideLookPath("node"); err == nil {
		version := guideVersion(ctx, at)
		if ctx.Err() != nil {
			return 0, true, errStopped
		}
		switch {
		case nodeAtLeast(version, a.node):
			return identity.ExitOK, false, nil
		case !linksInto(at, dir):
			if version == "" {
				version = "a program that does not say its version"
			}
			g.bad(name + " needs Node.js " + a.node + " or newer. " + at + " is " + version + ".")
			g.detail("Tego leaves it as it is. Update it the way it was installed, or put a newer one first on your PATH, then run tego setup again.")
			if nixos.Is() {
				g.detail(nodeWaysNixOS(a))
			}
			return identity.ExitFinding, true, nil
		}
	}
	stop := func(why string, lines ...string) (int, bool, error) {
		g.bad(name + " needs Node.js " + a.node + " or newer. " + why)
		for _, l := range lines {
			g.detail(l)
		}
		return identity.ExitFinding, true, nil
	}
	if nixos.Is() {
		// nodejs.org's file is linked for another system's loader, and a package is the way here with nix-ld on too.
		g.bad(name + " is not installed. Get it from nixpkgs: " + nodePackageNixOS(a))
		g.detail("Or add nodejs the same way (" + name + " needs Node.js " + a.node + " or newer, and Tego installs none on NixOS), and tego setup runs " + a.label + "'s own installer.")
		g.detail("Then run tego setup again.")
		return identity.ExitFinding, true, nil
	}
	arch := nodeArch()
	if arch == "" {
		return stop("nodejs.org has no file for this processor that Tego knows. Install Node.js and npm, then run tego setup again.")
	}
	for _, p := range nodeLinks(a.command) {
		at := filepath.Join(home, localBin, p)
		if fileExistsLstat(at) && !linksInto(at, dir) {
			return stop("None was found on your PATH, and "+tildeHome(at, home)+" is there already, so Tego puts nothing in its place.",
				"Add ~/.local/bin to your PATH if it is what you want to use, or move it away, then run tego setup again.")
		}
	}
	if fileExistsLstat(dir) && !nodeListed(home, dir) {
		return stop(tildeHome(dir, home) + " is there already, and Tego has no record of making it. Move it away, then run tego setup again.")
	}
	for _, tool := range []string{"curl", "tar"} {
		if _, err := guideLookPath(tool); err != nil {
			return stop("Tego fetches it with curl and unpacks it with tar, and " + tool + " is not on your PATH. Install " + tool + ", then run tego setup again.")
		}
	}
	code, err = g.nodeInstall(ctx, a, name, home, arch)
	return code, true, err
}

// nodeWaysNixOS is how a Node.js agent is had on NixOS.
func nodeWaysNixOS(a guideAgent) string {
	return "Get " + a.label + " from nixpkgs: " + nodePackageNixOS(a) + " Or add nodejs the same way, and tego setup runs " + a.label + "'s own installer."
}

// nodePackageNixOS is how the agent's own nixpkgs package is had.
func nodePackageNixOS(a guideAgent) string {
	return "add " + a.nixPackage + " to environment.systemPackages, or open one shell with it: nix-shell -p " + a.nixPackage + "."
}

// nodeListed reports whether Tego's list of what it made names dir as its Node.js.
func nodeListed(home, dir string) bool { return createdListed(home, createdNode, dir) }

// npmLine is the install line for the agent's npm package. No script of any package runs.
func npmLine(a guideAgent) string { return "npm install -g --ignore-scripts " + a.npmPackage }

// nodeInstall says what will be fetched and where it goes, asks once, and installs Node.js and the agent.
func (g *walk) nodeInstall(ctx context.Context, a guideAgent, name, home, arch string) (int, error) {
	g.detail(name + " needs Node.js " + a.node + " or newer, and there is none on your PATH. Tego can install both for your account, with no root:")
	g.cmd(nodePin.url(arch))
	g.cmd(npmLine(a))
	g.detail("The first is about 55 MB, checked against the sum in this program, and goes into ~/" + nodeDirRel + ". Both are linked from ~/" + localBin + ".")
	if _, theirs := nodePackages(filepath.Join(home, nodeDirRel)); len(theirs) > 0 {
		g.detail(fmt.Sprintf("It takes the place of the Node.js there now, and of the %d package%s you installed with its npm (%s).",
			len(theirs), plural(len(theirs)), printableNames(theirs)))
	}
	code, err := g.askInstall(ctx, installQuestion{
		ask: "Install Node.js and " + name + " now?", yes: "Into ~/" + nodeDirRel, no: "Shows what to install instead",
		name: "Node.js and " + name, runFirst: true,
		run: func(c context.Context) bool {
			return g.logged(c, home, a.label, func(log io.Writer) error { return installNodeAgent(c, a, home, arch, log) })
		},
		declined: func() {
			g.todo("Install Node.js " + a.node + " or newer with npm (https://nodejs.org/en/download), and " + name + " with this line, then run tego setup again:")
			g.cmd(npmLine(a))
		},
	})
	if code != identity.ExitOK || err != nil {
		return code, err
	}
	return g.programOnPath(ctx, name, a.command, home)
}

// guideFetch downloads url into the new file dest; a variable so a test fetches nothing. What it writes is checked by
// its sum, so a redirect may lead anywhere on https.
var guideFetch = func(ctx context.Context, url, dest string, log io.Writer) error {
	c := proc.Command("curl", "-fsSL", "--proto", "=https", "--connect-timeout", "20", "--retry", "3", "--max-filesize", "300000000", "-o", dest, "--", url)
	c.Stdout, c.Stderr = log, log
	return runGuideCommand(ctx, c)
}

// errNodeDownload marks a failure of the download from nodejs.org, which curl makes.
var errNodeDownload = errors.New("the download of Node.js stopped")

const (
	fetchOffline = "Check that this machine is online (behind a proxy, set https_proxy), then run tego setup again."
	fetchBlocked = "Something between this machine and nodejs.org may open the connection (a proxy or a filter), or this system's certificates or clock are wrong. Put that right, then run tego setup again."
)

// downloadCause is what stopped the download err tells of and what the person does about it, both "" where err is not
// the download's or curl's status names no cause (the manual's "EXIT CODES").
func downloadCause(err error) (why, todo string) {
	var ended interface{ ExitCode() int }
	if !errors.Is(err, errNodeDownload) || !errors.As(err, &ended) {
		return "", ""
	}
	switch ended.ExitCode() {
	case 6:
		return "no connection to nodejs.org: its name was not found", fetchOffline
	case 7:
		return "no connection to nodejs.org", fetchOffline
	case 28:
		return "no connection to nodejs.org: it did not answer in time", fetchOffline
	case 35:
		return "no secure connection to nodejs.org: the TLS handshake failed", fetchBlocked
	case 60:
		return "nodejs.org's certificate could not be checked", fetchBlocked
	}
	return "", ""
}

// nodeStages begins the name of the folder one download is unpacked in, beside nodeDirRel.
const nodeStages = ".nodejs-"

// nodeStagesLeft are the folders of downloads that never ended (the computer went off). A younger one may be another
// window's.
func nodeStagesLeft(home string) (left []string) {
	parent := filepath.Dir(filepath.Join(home, nodeDirRel))
	ents, _ := os.ReadDir(parent) // none there, none left
	for _, ent := range ents {
		if number, ok := strings.CutPrefix(ent.Name(), nodeStages); !ok || number == "" || strings.Trim(number, "0123456789") != "" || !ent.IsDir() {
			continue
		}
		if st, err := ent.Info(); err == nil && time.Since(st.ModTime()) > 24*time.Hour {
			left = append(left, filepath.Join(parent, ent.Name()))
		}
	}
	return left
}

// installNodeAgent fetches, checks and unpacks Node.js, installs a's package into it with npm, and links both from
// ~/.local/bin. Everything is made in a folder beside the final one and renamed when it is whole, so a stop or a failure
// leaves nothing but what was there.
func installNodeAgent(ctx context.Context, a guideAgent, home, arch string, log io.Writer) (err error) {
	dir := filepath.Join(home, nodeDirRel)
	if err := makeRecordedFolders(home, filepath.Dir(nodeDirRel)); err != nil {
		return err
	}
	for _, left := range nodeStagesLeft(home) {
		_ = os.RemoveAll(left) // tego uninstall looks for them too
	}
	stage, err := os.MkdirTemp(filepath.Dir(dir), nodeStages)
	if err != nil {
		return err
	}
	defer func() {
		if e := os.RemoveAll(stage); err == nil {
			err = e
		}
	}()
	file, tree := filepath.Join(stage, "node.tar.gz"), filepath.Join(stage, "tree")
	fmt.Fprintln(log, "fetching "+nodePin.url(arch))
	if err := guideFetch(ctx, nodePin.url(arch), file, log); err != nil {
		return fmt.Errorf("%w: %w", errNodeDownload, err)
	}
	switch sum, err := sumOfFile(file); {
	case err != nil:
		return err
	case sum != nodePin.sums[arch]:
		return fmt.Errorf("the downloaded Node.js is not the expected file (SHA-256 %s, expected %s)", sum, nodePin.sums[arch])
	}
	if err := os.Mkdir(tree, 0o755); err != nil {
		return err
	}
	run := func(argv ...string) error {
		c := proc.Command(argv[0], argv[1:]...)
		c.Stdout, c.Stderr = log, log
		return runGuideCommand(ctx, c)
	}
	if err := run("tar", "-xzf", file, "-C", tree, "--strip-components=1", "--no-same-owner"); err != nil {
		return fmt.Errorf("unpacking Node.js: %w", err)
	}
	if err := os.Remove(file); err != nil {
		return err
	}
	if err := run(filepath.Join(tree, "bin", "node"), "--version"); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("the Node.js from nodejs.org does not start on this system. Install Node.js with this system's own packages")
	}
	// npm's own cache and logs go into the folder that is removed, and the prefix is said, whatever the person's .npmrc says.
	npm := "PATH=" + shellword.Quote(filepath.Join(tree, "bin")) + `:"$PATH" ` + npmLine(a) + " --no-fund --no-audit --no-update-notifier --loglevel=error" +
		" --prefix " + shellword.Quote(tree) + " --cache " + shellword.Quote(filepath.Join(stage, "npm-cache"))
	if err := guideInstall(ctx, npm, log); err != nil {
		return fmt.Errorf("npm did not install %s: %w", a.label, err)
	}
	if _, err := os.Stat(filepath.Join(tree, "bin", a.command)); err != nil {
		return fmt.Errorf("npm installed no program named %s", a.command)
	}
	return publishNode(ctx, a, home, dir, tree)
}

// publishNode puts the finished tree at dir and links its programs from ~/.local/bin. The list names dir before it is
// there, so whatever stops this, a removal finds what was made.
func publishNode(ctx context.Context, a guideAgent, home, dir, tree string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	known := nodeListed(home, dir)
	recordCreated(home, createdThing{Kind: createdNode, Path: dir})
	if !nodeListed(home, dir) {
		return errors.New("the list of what Tego makes (~/" + createdRel + ") could not be written, so nothing was installed")
	}
	if known {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	if err := os.Rename(tree, dir); err != nil {
		return err
	}
	bin := filepath.Join(home, localBin)
	if err := makeRecordedFolders(home, localBin); err != nil {
		return err
	}
	for _, p := range nodeLinks(a.command) {
		at := filepath.Join(bin, p)
		if linksInto(at, dir) {
			if err := os.Remove(at); err != nil {
				return err
			}
		}
		if err := os.Symlink(filepath.Join(dir, "bin", p), at); err != nil {
			return err
		}
	}
	return nil
}

// makeRecordedFolders makes rel under home and puts each folder that was not there into the list of what Tego made.
func makeRecordedFolders(home, rel string) error {
	at := home
	for _, part := range strings.Split(rel, "/") {
		at = filepath.Join(at, part)
		switch err := os.Mkdir(at, 0o755); {
		case err == nil:
			recordCreated(home, createdThing{Kind: createdFolder, Path: at})
		case !errors.Is(err, fs.ErrExist):
			return err
		}
	}
	return nil
}

func sumOfFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
