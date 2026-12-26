// SPDX-License-Identifier: AGPL-3.0-only

package lima

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// template is the part of a Lima template this test reads.
type template struct {
	Images []struct {
		Location string `yaml:"location"`
		Arch     string `yaml:"arch"`
		Digest   string `yaml:"digest"`
	} `yaml:"images"`
	Provision []struct {
		Mode   string `yaml:"mode"`
		Script string `yaml:"script"`
	} `yaml:"provision"`
	PortForwards []struct {
		GuestPort int  `yaml:"guestPort"`
		Ignore    bool `yaml:"ignore"`
	} `yaml:"portForwards"`
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func load(t *testing.T) (string, template) {
	t.Helper()
	raw := read(t, "tego.yaml")
	var tpl template
	if err := yaml.Unmarshal([]byte(raw), &tpl); err != nil {
		t.Fatal(err)
	}
	return raw, tpl
}

// repo is the OWNER/NAME scripts/install.sh installs from, which the template's URLs must name.
func repo(t *testing.T) string {
	t.Helper()
	src := read(t, "../../scripts/install.sh")
	owner := regexp.MustCompile(`(?m)^repo_owner="([^"]+)"$`).FindStringSubmatch(src)
	name := regexp.MustCompile(`(?m)^repo_name="([^"]+)"$`).FindStringSubmatch(src)
	if owner == nil || name == nil {
		t.Fatal("scripts/install.sh has no repo_owner/repo_name line")
	}
	return owner[1] + "/" + name[1]
}

// TestImagesAreUbuntu2404ForBothMacArchitectures: Apple silicon boots the arm64 image, an Intel Mac the amd64 one,
// and every image must have a digest; there is no mutable fallback.
func TestImagesAreUbuntu2404ForBothMacArchitectures(t *testing.T) {
	_, tpl := load(t)
	file := map[string]string{"aarch64": "ubuntu-24.04-server-cloudimg-arm64.img", "x86_64": "ubuntu-24.04-server-cloudimg-amd64.img"}
	digest := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	pinned := map[string]bool{}
	for _, img := range tpl.Images {
		want, ok := file[img.Arch]
		if !ok {
			t.Errorf("image %s: arch %q, want aarch64 or x86_64", img.Location, img.Arch)
			continue
		}
		if !strings.HasPrefix(img.Location, "https://cloud-images.ubuntu.com/releases/noble/") || !strings.HasSuffix(img.Location, "/"+want) {
			t.Errorf("image %s for %s: want Ubuntu 24.04's %s", img.Location, img.Arch, want)
		}
		if !digest.MatchString(img.Digest) {
			t.Errorf("image %s: digest %q is not sha256:<64 hex>; no unpinned fallback is allowed", img.Location, img.Digest)
		}
		pinned[img.Arch] = true
	}
	for arch := range file {
		if !pinned[arch] {
			t.Errorf("%s: no pinned image", arch)
		}
	}
}

// TestProvisionRunsTheOneLineInstall holds the selected-release download and verification
// order: no installer is executed before its digest has been checked.
func TestProvisionRunsTheOneLineInstall(t *testing.T) {
	raw, tpl := load(t)
	if !strings.Contains(raw, `release_base: "https://github.com/`+repo(t)+`/releases/download"`) {
		t.Fatal("direct template starts must default to the release download base")
	}
	n := 0
	for _, p := range tpl.Provision {
		if !strings.Contains(p.Script, "install.sh") {
			continue
		}
		n++
		if p.Mode != "user" {
			t.Errorf("the install runs in mode %q; want user", p.Mode)
		}
		steps := []string{
			`set -eu -o pipefail`,
			`version="$PARAM_tego_version"`,
			`base="$PARAM_release_base"`,
			`curl -fsSL "$base/$version/install.sh" -o "$work/install.sh"`,
			`expected="$PARAM_installer_sha256"`,
			`[ -n "$expected" ]`,
			`printf '%s  %s\n' "$expected" "$work/install.sh" | sha256sum -c -`,
			`TEGO_VERSION="$version" TEGO_BASE_URL="$base" TEGO_CHECKSUMS_SHA256="$PARAM_checksums_sha256" sh "$work/install.sh"`,
		}
		pos := 0
		for _, step := range steps {
			i := strings.Index(p.Script[pos:], step)
			if i < 0 {
				t.Fatalf("provisioning is missing the next verified-install step %q", step)
			}
			pos += i + len(step)
		}
		if regexp.MustCompile(`\|[ \t]*(?:sh|bash)(?:[ \t\n]|$)`).MatchString(p.Script) || strings.Count(p.Script, `sh "$work/install.sh"`) != 1 {
			t.Error("provisioning must execute only the checked local installer")
		}
		if strings.Contains(p.Script, "releases/latest/download/install.sh") {
			t.Error("provisioning must download the selected release's installer")
		}
	}
	if n != 1 {
		t.Errorf("%d provision steps run install.sh; want 1", n)
	}
	if strings.Contains(raw, "raw.githubusercontent.com") {
		t.Error("the template fetches a file from a branch; take it from the release")
	}
	start := fmt.Sprintf("limactl start --name=tego https://github.com/%s/releases/latest/download/tego.yaml", repo(t))
	if !strings.Contains(raw, start) {
		t.Errorf("the header does not give %q", start)
	}
}

// TestADirectStartPicksItsRelease runs the provisioning script of a direct template start over a stand-in curl: with
// tego_version "latest" it installs the newer of the template's own release and the latest, its own when the latest
// cannot be learned, and stops on an own release that is not one (ADR 0204).
func TestADirectStartPicksItsRelease(t *testing.T) {
	_, tpl := load(t)
	script := ""
	for _, p := range tpl.Provision {
		if strings.Contains(p.Script, "install.sh") {
			script = p.Script
		}
	}
	if script == "" {
		t.Fatal("no provision step runs install.sh")
	}
	installer := "#!/bin/sh\necho \"installed $TEGO_VERSION\"\n"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(installer)))
	curl := `#!/bin/sh
out='' url=''
while [ "$#" -gt 0 ]; do
	case "$1" in
		-o) out=$2; shift 2 ;;
		-w | --max-time) shift 2 ;;
		-*) shift ;;
		*) url=$1; shift ;;
	esac
done
echo "$url" >>"$LOG"
case "$url" in
	https://github.com/` + repo(t) + `/releases/latest)
		[ -n "$LATEST" ] || exit 7
		printf 'https://github.com/` + repo(t) + `/releases/tag/%s' "$LATEST" ;;
	*/install.sh) cp "$INSTALLER" "$out" ;;
	*) exit 22 ;;
esac
`
	for _, c := range []struct {
		name, version, own, latest string
		want                       string // the release installed; "" when the script must stop
		fellBack                   bool
	}{
		{name: "own newer than latest", own: "v0.3.0", latest: "v0.2.0", want: "v0.3.0"},
		{name: "own older than latest", own: "v0.2.0", latest: "v0.3.0", want: "v0.3.0"},
		{name: "own equal to latest", own: "v0.2.0", latest: "v0.2.0", want: "v0.2.0"},
		{name: "a candidate ahead of latest", own: "v0.2.0-rc.8", latest: "v0.1.3", want: "v0.2.0-rc.8"},
		{name: "a candidate of the latest", own: "v0.2.0-rc.8", latest: "v0.2.0", want: "v0.2.0"},
		{name: "a later candidate than the latest one", own: "v0.2.0-rc.2", latest: "v0.2.0-rc.10", want: "v0.2.0-rc.10"},
		{name: "lookup fails", own: "v0.2.0-rc.8", want: "v0.2.0-rc.8", fellBack: true},
		{name: "a lookup that names no release", own: "v0.2.0", latest: "v0.3.0;x", want: "v0.2.0"},
		{name: "no own release", latest: "v0.3.0", want: "v0.3.0"},
		{name: "lookup fails with no own release"},
		{name: "own release that is not one", own: "v0.2.0;x", latest: "v0.1.3"},
		{name: "a version named beside an own release", version: "v0.1.3", own: "v0.3.0", latest: "v0.2.0", want: "v0.1.3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			files := map[string]string{"bin/curl": curl, "installer": installer}
			if _, err := os.Stat("/usr/bin/sha256sum"); err != nil { // on a Mac: the script runs in the VM, which has it
				files["bin/sha256sum"] = "#!/bin/sh\nexec /usr/bin/shasum -a 256 \"$@\"\n"
			}
			for name, body := range files {
				p := filepath.Join(home, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			version := c.version
			if version == "" {
				version = "latest"
			}
			log := filepath.Join(home, "log")
			cmd := exec.Command("bash", "-c", script)
			cmd.Env = []string{
				"HOME=" + home, "TMPDIR=" + home, "PATH=" + filepath.Join(home, "bin") + ":/usr/bin:/bin", "LOG=" + log,
				"LATEST=" + c.latest, "INSTALLER=" + filepath.Join(home, "installer"), "PARAM_tego_version=" + version,
				"PARAM_release_base=https://mirror.invalid/d", "PARAM_installer_sha256=" + sum, "PARAM_checksums_sha256=",
				"PARAM_own_release=" + c.own,
			}
			out, err := cmd.CombinedOutput()
			asked, _ := os.ReadFile(log)
			if c.want == "" {
				if err == nil || strings.Contains(string(asked), "mirror.invalid") {
					t.Fatalf("the script went on to download: err=%v\n%s\n%s", err, out, asked)
				}
				if c.own != "" && !strings.Contains(string(out), "names a release that is not a release version") {
					t.Errorf("the stop does not say why:\n%s", out)
				}
				return
			}
			if err != nil || !strings.Contains(string(out), "installed "+c.want+"\n") {
				t.Fatalf("want %s installed: err=%v\n%s\n%s", c.want, err, out, asked)
			}
			line := "GitHub did not name the latest version. Installing " + c.want + ", the release this template belongs to."
			if c.fellBack && !strings.Contains(string(out), line) {
				t.Errorf("the fallback is not said:\n%s", out)
			}
			if c.version != "" && strings.Contains(string(asked), "releases/latest") {
				t.Errorf("a named version still looked the latest up:\n%s", asked)
			}
		})
	}
}

// TestTheDashboardPortIsNotForwardedByTheGuestAgent: the dashboard serves only its own user's connections, and
// Lima's default forwarder connects as root in the VM, so its port is left to the SSH forward the message gives.
func TestTheDashboardPortIsNotForwardedByTheGuestAgent(t *testing.T) {
	raw, tpl := load(t)
	serve := read(t, "../../internal/control/cli/serve.go")
	if !strings.Contains(serve, `fs.String("addr", "127.0.0.1:8484",`) {
		t.Fatal("tego serve's default address is no longer 127.0.0.1:8484: change the template's port and this test")
	}
	ignored := false
	for _, pf := range tpl.PortForwards {
		ignored = ignored || (pf.GuestPort == 8484 && pf.Ignore)
	}
	if !ignored {
		t.Error("portForwards does not ignore guest port 8484")
	}
	if !strings.Contains(raw, "-o ExitOnForwardFailure=yes -L 127.0.0.1:8484:127.0.0.1:8484 lima-{{.Name}}") {
		t.Error("the message does not give the SSH forward of port 8484")
	}
}

// TestInstallerDocumentsGHAssetAttestations keeps the Linux install instructions
// distinct about cosign signatures and gh's per-asset provenance checks.
func TestInstallerDocumentsGHAssetAttestations(t *testing.T) {
	doc := read(t, "../../docs/install/verify.md")
	if !strings.Contains(doc, "cosign verifies the checksums file's signature; gh verifies each asset's build provenance attestation") {
		t.Error("Linux instructions must distinguish the checksums signature from asset provenance attestations")
	}
}
