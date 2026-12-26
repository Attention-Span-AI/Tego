// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// changelogHeading is the unreleased section's heading for the core-tool name rule; the public cut's changelog is another
// file, which a check of these words leaves alone.
const changelogHeading = "Stricter: an allow of one core tool admits that tool only (ADR 0174 D18)"

// changelogText is the private changelog's text: docs/CHANGELOG.md and every entry kept in changes/ (the unreleased
// entries are files, tools/oss/fragments.py assembles the page), without the entry files' headers.
func changelogText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	err = filepath.WalkDir("../../changes", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".frag") {
			return err
		}
		entry, err := os.ReadFile(path)
		text += "\n" + string(entry)
		return err
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return text
}

// TestCoreToolRuleWordsFollowTheStartLine is follow item 7 of the review of ADR 0174 D18: where the pages say when the
// core-tool name rule holds, they name the run's start line (`best_effort` listing exec.rules/argv), not tier names, since
// at a root level the pin claim can fail and the run then lists exec.rules/argv; and the NixOS page says, as the compile
// note does, that fs decides what an allowed program changes and that an allowed program can load its own code. The
// NixOS words are on the details page (docs/user/nixos-details.md).
func TestCoreToolRuleWordsFollowTheStartLine(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(b)), " ")
	}
	page := read("../../docs/user/nixos-details.md")
	for _, want := range []string{"`fs` decides what an allowed program changes", "load its own code into an allowed one", "start line lists `exec.rules/argv`"} {
		if !strings.Contains(page, want) {
			t.Errorf("docs/user/nixos-details.md lacks %q", want)
		}
	}
	if strings.Contains(page, "At Basic, and at Plus without the decision plane, this is best effort") {
		t.Error("docs/user/nixos-details.md names tier levels for when the core-tool name rule is best effort")
	}
	if log := strings.Join(strings.Fields(changelogText(t)), " "); strings.Contains(log, changelogHeading) && strings.Contains(log, "held by the kernel at Plus with the decision plane and at Max") {
		t.Error("docs/CHANGELOG.md names tier levels for when the core-tool name rule is held")
	}
	gaps := read("../../docs/GAPS.md")
	if strings.Contains(gaps, "held by the kernel at Plus with the decision plane and at Max, best effort at Basic and the fanotify fallback") {
		t.Error("docs/GAPS.md C63 names tier levels for when the core-tool name rule is held")
	}
	if !strings.Contains(gaps, "where the run's start line does not list `exec.rules/argv`") {
		t.Error("docs/GAPS.md C63 does not say the start line decides")
	}
}

// TestChangelogSaysACoreToolRuleContractCanNowBeRefused is follow item 8: on a GNU single-file system a contract with
// exec.assurance: kernel and only bare exec.allow names ran at Basic before and now stops at start, because the core-tool
// name rule is a command rule that the Basic level holds only as best effort; the unreleased changelog says so, and why.
func TestChangelogSaysACoreToolRuleContractCanNowBeRefused(t *testing.T) {
	log := strings.Join(strings.Fields(changelogText(t)), " ")
	if !strings.Contains(log, changelogHeading) {
		return
	}
	for _, want := range []string{"`exec.assurance: kernel` and only bare `exec.allow` names", "refused at start", "the core-tool name rule is a command rule"} {
		if !strings.Contains(log, want) {
			t.Errorf("docs/CHANGELOG.md lacks %q", want)
		}
	}
}
