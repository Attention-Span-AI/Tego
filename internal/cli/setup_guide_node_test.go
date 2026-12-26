// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const piPackage = "@earendil-works/pi-coding-agent"

// standInNode is a file with the layout of nodejs.org's: a node that says its version, and an npm that installs the
// package it is given into the prefix it is given and refuses a line without --ignore-scripts.
func standInNode(t *testing.T) []byte {
	t.Helper()
	npm := `#!/bin/sh
prefix= scripts=run
while [ $# -gt 0 ]; do
	case $1 in
	--ignore-scripts) scripts=no ;;
	--prefix) prefix=$2; shift ;;
	--cache) mkdir -p "$2" && echo log > "$2/npm.log"; shift ;;
	@*) pkg=$1 ;;
	esac
	shift
done
[ "$scripts" = no ] || { echo "npm would run scripts" >&2; exit 7; }
mkdir -p "$prefix/lib/node_modules/$pkg" || exit 1
printf '#!/bin/sh\necho 1.11.0\n' > "$prefix/lib/node_modules/$pkg/cli.js"
chmod 755 "$prefix/lib/node_modules/$pkg/cli.js"
ln -s "../lib/node_modules/$pkg/cli.js" "$prefix/bin/pi"
`
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	for _, f := range []struct{ name, data string }{
		{"node-x/bin/node", "#!/bin/sh\necho " + nodePin.version + "\n"},
		{"node-x/bin/npm", npm},
		{"node-x/bin/npx", "#!/bin/sh\n"},
		{"node-x/lib/node_modules/npm/package.json", "{}\n"},
		{"node-x/lib/node_modules/corepack/package.json", "{}\n"},
	} {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(w.Close(), z.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// nodeRig is a home on a machine that is not NixOS and whose PATH holds the usual tools and no Node.js. What
// nodejs.org would serve is file, and the pin is file's own sum. fetched counts the downloads.
type nodeRig struct {
	home, path string
	file       []byte
	fetched    int
}

func newNodeRig(t *testing.T) *nodeRig {
	t.Helper()
	r := &nodeRig{home: t.TempDir(), path: t.TempDir(), file: standInNode(t)}
	for _, tool := range []string{"sh", "tar", "gzip", "curl", "mkdir", "chmod", "ln", "cat"} {
		at, err := guideLookPath(tool)
		if tool == "curl" {
			at, err = guideLookPath("true") // the guide only looks for it: guideFetch is a stand-in
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(at, filepath.Join(r.path, tool)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", r.path)
	r.system(t, "ubuntu")
	oldPin, oldFetch, oldUID := nodePin, guideFetch, learnEUID
	t.Cleanup(func() { nodePin, guideFetch, learnEUID = oldPin, oldFetch, oldUID })
	learnEUID = func() int { return 1000 }
	nodePin.sums = map[string]string{nodeArch(): sha256Hex(r.file)}
	guideFetch = func(_ context.Context, url, dest string, _ io.Writer) error {
		r.fetched++
		if want := "https://nodejs.org/dist/" + nodePin.version + "/node-" + nodePin.version + "-linux-" + nodeArch() + ".tar.gz"; url != want {
			t.Errorf("fetched %s, want %s", url, want)
		}
		return os.WriteFile(dest, r.file, 0o600)
	}
	return r
}

func (r *nodeRig) system(t *testing.T, id string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nixos.UseOSRelease(f))
}

func (r *nodeRig) program(t *testing.T, name, script string) string {
	t.Helper()
	at := filepath.Join(r.path, name)
	if err := os.WriteFile(at, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return at
}

// pi walks the guide's install step for Pi with the answers given.
func (r *nodeRig) pi(answers string) (int, string, *walk) {
	var out bytes.Buffer
	g := newWalk(strings.NewReader(answers), &out, false)
	g.startPath = os.Getenv("PATH")
	a := guideAgents[2]
	code, _ := g.installed(context.Background(), a, a.label, a.command, r.home)
	return code, out.String(), g
}

// left lists what is under rel in the home, "" when it is not there.
func (r *nodeRig) left(rel string) string {
	ents, _ := os.ReadDir(filepath.Join(r.home, rel))
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

// TestSetupBringsNodeForPi: on a machine with no Node.js the guide asks once, installs the pinned Node.js in Tego's own
// folder and Pi in it, and leaves nothing beside them; the uninstall takes all of it away.
func TestSetupBringsNodeForPi(t *testing.T) {
	r := newNodeRig(t)
	configMade := configDirExists(r.home) // the guide itself notes the ~/.config it makes, around all of its steps
	code, out, g := r.pi("1\n")
	recordConfigDirMade(r.home, configMade)
	if code != identity.ExitOK || r.fetched != 1 {
		t.Fatalf("exit %d, %d downloads\n%s", code, r.fetched, out)
	}
	wantAll(t, "the offer", out, "Pi needs Node.js 22.19 or newer, and there is none on your PATH", nodePin.url(nodeArch()),
		"npm install -g --ignore-scripts "+piPackage, "Install Node.js and Pi now?", "~/.local/share/tego/nodejs", "✓ Installed Pi 1.11.0")
	if strings.Count(out, "Enter a number") != 1 {
		t.Errorf("the guide asked more than once:\n%s", out)
	}
	dir := filepath.Join(r.home, nodeDirRel)
	for _, p := range []string{"node", "npm", "npx", "pi"} {
		at := filepath.Join(r.home, localBin, p)
		if _, err := os.Stat(at); err != nil || !linksInto(at, dir) {
			t.Errorf("%s is not a working link into Tego's Node.js: %v", at, err)
		}
	}
	if g.pathExport != filepath.Join(r.home, localBin) {
		t.Errorf("the next steps do not add ~/.local/bin to the shell: %q", g.pathExport)
	}
	if got := r.left(".local/share/tego"); got != "nodejs" {
		t.Errorf("the install left %q beside its folder", got)
	}
	if _, err := os.Lstat(filepath.Join(r.home, ".npm")); err == nil {
		t.Error("npm's cache was left in the home")
	}

	// The next setup finds Node.js and Pi and fetches nothing.
	if code, out, _ := r.pi(""); code != identity.ExitOK || r.fetched != 1 || !strings.Contains(out, "Pi 1.11.0 is installed") {
		t.Errorf("a second setup: exit %d, %d downloads\n%s", code, r.fetched, out)
	}

	u := newRig(t)
	u.home, u.env.home = r.home, r.home
	u.env.self = ""
	if code := u.everythingYes(); code != identity.ExitOK {
		t.Fatalf("uninstall: exit %d\n%s", code, u.out)
	}
	wantAll(t, "the uninstall", u.out.String(), "~/.local/share/tego/nodejs (Node.js and Pi, which tego setup installed)", "Tego is removed")
	if got := r.left(""); got != "" {
		t.Errorf("the uninstall left %q in the home\n%s", got, u.out)
	}
}

// TestSetupNodeIsCheckedAgainstThePin: a file that is not the pinned one is not unpacked, and nothing of the attempt stays.
func TestSetupNodeIsCheckedAgainstThePin(t *testing.T) {
	r := newNodeRig(t)
	nodePin.sums = map[string]string{nodeArch(): strings.Repeat("0", 64)}
	code, out, _ := r.pi("1\n")
	if code != identity.ExitFinding || !strings.Contains(out, "is not the expected file") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if got := r.left(".local/share/tego") + r.left(localBin); got != "" {
		t.Errorf("a refused file left %q", got)
	}
}

// TestSetupNodeStopsLeaveNothing: a download that ends in the middle leaves no half-made folder.
func TestSetupNodeStopsLeaveNothing(t *testing.T) {
	r := newNodeRig(t)
	guideFetch = func(context.Context, string, string, io.Writer) error { return context.Canceled }
	code, out, _ := r.pi("1\n")
	if code != identity.ExitFinding || !strings.Contains(out, "the download of Node.js stopped") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if got := r.left(".local/share/tego") + r.left(localBin); got != "" {
		t.Errorf("a stopped install left %q", got)
	}
}

// TestSetupNodeNamesThePackagesItWouldRemove: a second install puts a new folder in the place of the first, so the
// question names the packages of the person's that are in it, and No keeps them.
func TestSetupNodeNamesThePackagesItWouldRemove(t *testing.T) {
	r := newNodeRig(t)
	if code, out, _ := r.pi("1\n"); code != identity.ExitOK || strings.Contains(out, "takes the place") {
		t.Fatalf("the first install: exit %d\n%s", code, out)
	}
	theirs := filepath.Join(r.home, nodeDirRel, "lib/node_modules/typescript/package.json")
	write(t, theirs, "{}")
	for _, p := range nodeLinks("pi") {
		if err := os.Remove(filepath.Join(r.home, localBin, p)); err != nil {
			t.Fatal(err)
		}
	}
	_, out, _ := r.pi("2\n")
	wantAll(t, "the question", out, "It takes the place of the Node.js there now, and of the 1 package you installed with its npm (typescript).", "Install Node.js and Pi now?")
	if _, err := os.Stat(theirs); err != nil || r.fetched != 1 {
		t.Errorf("No removed the package (%v), or fetched: %d downloads", err, r.fetched)
	}
}

// TestSetupNodeSaidNo: No fetches nothing and says what to install.
func TestSetupNodeSaidNo(t *testing.T) {
	r := newNodeRig(t)
	code, out, _ := r.pi("2\n")
	if code != identity.ExitFinding || r.fetched != 0 || r.left("") != "" {
		t.Errorf("exit %d, %d downloads, left %q", code, r.fetched, r.left(""))
	}
	wantAll(t, "no", out, "Install Node.js 22.19 or newer with npm (https://nodejs.org/en/download)", "npm install -g --ignore-scripts "+piPackage)
}

// TestSetupLeavesAPersonsNodeAlone: a Node.js that is too old is named with its path and version, and one that will do is
// used with Pi's own installer. A file of the person's where a link would go stops the offer.
func TestSetupLeavesAPersonsNodeAlone(t *testing.T) {
	t.Run("too old", func(t *testing.T) {
		r := newNodeRig(t)
		at := r.program(t, "node", "echo v18.19.1")
		code, out, _ := r.pi("1\n")
		if code != identity.ExitFinding || r.fetched != 0 || strings.Contains(out, "now?") {
			t.Errorf("exit %d, %d downloads\n%s", code, r.fetched, out)
		}
		wantAll(t, "too old", out, "Pi needs Node.js 22.19 or newer. "+at+" is 18.19.1.", "Tego leaves it as it is")
	})
	t.Run("new enough", func(t *testing.T) {
		r := newNodeRig(t)
		r.program(t, "node", "echo v24.1.0")
		old := guideInstall
		t.Cleanup(func() { guideInstall = old })
		line := ""
		guideInstall = func(_ context.Context, l string, _ io.Writer) error {
			line = l
			return errors.New("stand-in stops here")
		}
		_, out, _ := r.pi("1\n")
		if line != guideAgents[2].install || r.fetched != 0 {
			t.Errorf("ran %q with %d downloads\n%s", line, r.fetched, out)
		}
	})
	t.Run("a node of theirs in ~/.local/bin", func(t *testing.T) {
		r := newNodeRig(t)
		write(t, filepath.Join(r.home, localBin, "node"), "theirs")
		code, out, _ := r.pi("1\n")
		if code != identity.ExitFinding || r.fetched != 0 || !strings.Contains(out, "~/.local/bin/node is there already") {
			t.Errorf("exit %d, %d downloads\n%s", code, r.fetched, out)
		}
	})
	t.Run("a folder of theirs where Tego's goes", func(t *testing.T) {
		r := newNodeRig(t)
		write(t, filepath.Join(r.home, nodeDirRel, "notes"), "theirs")
		code, out, _ := r.pi("1\n")
		if code != identity.ExitFinding || r.fetched != 0 || !strings.Contains(out, "Tego has no record of making it") {
			t.Errorf("exit %d, %d downloads\n%s", code, r.fetched, out)
		}
	})
}

// TestSetupNodeOnNixOS: nodejs.org's file cannot start there, so nothing is offered or run and the nixpkgs ways are named.
func TestSetupNodeOnNixOS(t *testing.T) {
	r := newNodeRig(t)
	r.system(t, "nixos")
	code, out, _ := r.pi("1\n")
	if code != identity.ExitFinding || r.fetched != 0 || strings.Contains(out, "now?") {
		t.Errorf("exit %d, %d downloads\n%s", code, r.fetched, out)
	}
	wantAll(t, "NixOS", out, "add pi-coding-agent to environment.systemPackages", "nix-shell -p pi-coding-agent", "add nodejs the same way")
	// The first line says what is missing and how to get it; what Node.js has to do with it comes after.
	marked := out[strings.Index(out, "✗"):]
	if !strings.HasPrefix(marked, "✗ Pi is not installed. Get it from nixpkgs: add "+guideAgents[2].nixPackage) {
		t.Errorf("the marked line:\n%s", out)
	}
	if strings.Index(out, "Node.js 22.19") < strings.Index(out, "nix-shell -p ") {
		t.Errorf("Node.js comes before the cure:\n%s", out)
	}
}

// exitedWith is a command's end with this status.
type exitedWith int

func (e exitedWith) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitedWith) ExitCode() int { return int(e) }

// TestSetupNodeSaysWhyTheDownloadStopped: a status of curl's that names its cause is said as that cause, then what to
// do, then where the log is; any other keeps curl's own lines.
func TestSetupNodeSaysWhyTheDownloadStopped(t *testing.T) {
	for _, tc := range []struct {
		status    int
		why, then string
	}{
		{6, "no connection to nodejs.org: its name was not found", "Check that this machine is online"},
		{7, "no connection to nodejs.org", "Check that this machine is online"},
		{28, "no connection to nodejs.org: it did not answer in time", "Check that this machine is online"},
		{35, "no secure connection to nodejs.org: the TLS handshake failed", "a proxy or a filter"},
		{60, "nodejs.org's certificate could not be checked", "a proxy or a filter"},
		{23, "the download of Node.js stopped: exit status 23", "curl: (23) the line curl wrote"},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			r := newNodeRig(t)
			guideFetch = func(_ context.Context, _, _ string, log io.Writer) error {
				fmt.Fprintf(log, "curl: (%d) the line curl wrote\n", tc.status)
				return exitedWith(tc.status)
			}
			code, out, _ := r.pi("1\n")
			why, then, log := strings.Index(out, "Pi didn't install: "+tc.why), strings.Index(out, tc.then), strings.Index(out, "setup-install.log")
			if code != identity.ExitFinding || why < 0 || then < why || log < then {
				t.Errorf("exit %d, want the reason, then what to do, then the log:\n%s", code, out)
			}
			if tc.status != 23 && (strings.Contains(out, "exit status") || strings.Contains(out, "the line curl wrote")) {
				t.Errorf("curl's own words stand beside the reason:\n%s", out)
			}
		})
	}
}

// TestUninstallAsksAboutPackagesInstalledWithTegosNode: the folder is the person's too once they used its npm.
func TestUninstallAsksAboutPackagesInstalledWithTegosNode(t *testing.T) {
	r := newRig(t)
	dir := r.path(nodeDirRel)
	write(t, filepath.Join(dir, "lib/node_modules/npm/package.json"), "{}")
	write(t, filepath.Join(dir, "lib/node_modules/"+piPackage+"/package.json"), "{}")
	write(t, filepath.Join(dir, "lib/node_modules/typescript/package.json"), "{}")
	rigList(r, createdThing{Kind: createdNode, Path: dir})
	if code := r.everythingYes(); code != identity.ExitOK || !r.exists(nodeDirRel) {
		t.Fatalf("exit %d, kept %v\n%s", code, r.exists(nodeDirRel), r.out)
	}
	wantAll(t, "kept", r.out.String(), "kept, it holds 1 package you installed with its npm (typescript)")
}

// TestUninstallTakesOnlyTegosOwnNodeFolder: a list line that names another folder is refused, and a link of the person's
// in ~/.local/bin to another Node.js stays.
func TestUninstallTakesOnlyTegosOwnNodeFolder(t *testing.T) {
	r := newRig(t)
	write(t, r.path("work/main.go"), "theirs")
	write(t, r.path(nodeDirRel+"/bin/node"), "")
	for name, to := range map[string]string{"node": r.path(nodeDirRel + "/bin/node"), "deno": r.path("work/main.go")} {
		if err := os.Symlink(to, r.path(localBin+"/"+name)); err != nil {
			t.Fatal(err)
		}
	}
	rigList(r, createdThing{Kind: createdNode, Path: r.path("work")}, createdThing{Kind: createdNode, Path: r.path(nodeDirRel)})
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if !r.exists("work/main.go") || !r.exists(localBin+"/deno") || r.exists(nodeDirRel) || r.exists(localBin+"/node") {
		t.Errorf("work %v, deno %v, nodejs %v, node %v\n%s", r.exists("work/main.go"), r.exists(localBin+"/deno"), r.exists(nodeDirRel), r.exists(localBin+"/node"), r.out)
	}
}

func TestNodeAtLeast(t *testing.T) {
	for v, want := range map[string]bool{"v22.19.0": true, "22.24.0": true, "v24.0.0": true, "v22.18.9": false, "v18.19.1": false, "v9.99.0": false, "": false, "nonsense": false} {
		if got := nodeAtLeast(v, "22.19"); got != want {
			t.Errorf("nodeAtLeast(%q) = %v", v, got)
		}
	}
}

// TestNodePinIsWhole: the pin names a release of a line that Pi runs on and a sum for each architecture Tego is built for.
func TestNodePinIsWhole(t *testing.T) {
	if !regexp.MustCompile(`^v2[24]\.[0-9]+\.[0-9]+$`).MatchString(nodePin.version) {
		t.Errorf("the pinned version is %q", nodePin.version)
	}
	for _, a := range guideAgents {
		if a.node != "" && !nodeAtLeast(nodePin.version, a.node) {
			t.Errorf("%s needs %s, newer than the pinned %s", a.label, a.node, nodePin.version)
		}
		if (a.node == "") != (a.npmPackage == "") || (a.node == "") != (a.nixPackage == "") {
			t.Errorf("%s: node, npmPackage and nixPackage go together", a.label)
		}
	}
	for _, arch := range []string{"x64", "arm64"} {
		if !isHexDigest(nodePin.sums[arch]) {
			t.Errorf("no sum for %s", arch)
		}
	}
}
