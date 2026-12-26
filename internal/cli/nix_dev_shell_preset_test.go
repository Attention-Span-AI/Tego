// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// devShellContract is the contract a tester runs in a flake dev shell: both presets, a writable temporary folder set with
// env.set as an absolute path (the token expands to the project's absolute folder), nothing else.
const devShellContract = "version: 0\nname: devshell\nextends: [tego/no-secrets, tego/nix-dev-shell]\ncommand: [\"true\"]\n" +
	"fs:\n  write: [./out/, ./.tego/tmp/]\nenv:\n  set:\n    TMPDIR: \"${TEGO_PROJECT_DIR}/.tego/tmp\"\n"

// ADR 0174 D14: tego/nix-dev-shell beside tego/no-secrets compiles, and the merged contract passes both lists (25 and 29
// names) and sets the temporary folder by env.set; the dev shell's own temporary-folder names are not among them.
func TestNixDevShellPresetComposesBesideNoSecrets(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	fixedEnviron(t)
	buildsTiers(t, backend.TierLandlock, backend.TierCgroup)
	presetContract(t, "[tego/no-secrets, tego/nix-dev-shell]") // makes the project folder and changes into it
	for _, d := range []string{"out", ".tego/tmp"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, "agent.yaml", devShellContract)
	code, out, errs := run(t, "compile", "agent.yaml", "--offline", "--merged")
	if code != identity.ExitOK || strings.Contains(errs, "error:") || strings.Contains(errs, "<builtin>") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	for _, want := range []string{"PATH", "HOME", "NIX_CFLAGS_COMPILE", "NIX_LDFLAGS", "PKG_CONFIG_PATH", "NIX_CC_WRAPPER_TARGET_HOST_x86_64_unknown_linux_gnu",
		"NIX_CC_WRAPPER_TARGET_HOST_aarch64_unknown_linux_gnu", "SOURCE_DATE_EPOCH", "IN_NIX_SHELL", "TMPDIR"} {
		if !strings.Contains(out, want) {
			t.Errorf("the merged contract lacks %s:\n%s", want, out)
		}
	}
	for _, name := range []string{"TMP\n", "TEMP\n", "TEMPDIR", "shellHook", "buildPhase"} {
		if strings.Contains(out, "- "+name) {
			t.Errorf("the merged contract passes %q", name)
		}
	}
}

// Alone, the preset makes the environment an allow-list of its 29 names without PATH, and compile says so; the README says to
// use it beside tego/no-secrets.
func TestNixDevShellPresetAloneNeedsPath(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	fixedEnviron(t)
	f := presetContract(t, "tego/nix-dev-shell")
	code, _, errs := run(t, "compile", f, "--offline")
	if code == identity.ExitOK || !strings.Contains(errs, "env.pass must include PATH") {
		t.Fatalf("exit %d\n%s", code, errs)
	}
}
